///|
fn evaluate_payload(
  payload : String,
  spec : @latticelog.ShredSpec,
) -> Json raise @latticelog.DatalogError {
  let eng = @latticelog.Engine::new(
    config=@latticelog.EngineConfig::new(enable_provenance=true),
  )
  eng.load_program(guard_policy_program)
  evaluate_with_engine(eng, payload, spec)
}

///|
fn parse_pos_int(s : String) -> Int32 {
  let mut acc : Int32 = 0
  for c in s {
    if c >= '0' && c <= '9' {
      acc = acc * 10 + (c.to_int() - '0'.to_int())
    }
  }
  if acc <= 0 { 1 } else { acc }
}

///|
fn summarize_samples_us(samples : Array[Double]) -> Json {
  let sorted = samples.copy()
  sorted.sort()
  let n = sorted.length()
  let mut sum = 0.0
  for x in sorted {
    sum += x
  }
  let p50 = sorted[(n - 1) * 50 / 100]
  let p95 = sorted[(n - 1) * 95 / 100]
  let mx = sorted[n - 1]
  j_obj([
    ("count", Json::number(n.to_double())),
    ("mean_us", Json::number((sum / n.to_double() * 100.0).round() / 100.0)),
    ("p50_us", Json::number((p50 * 100.0).round() / 100.0)),
    ("p95_us", Json::number((p95 * 100.0).round() / 100.0)),
    ("max_us", Json::number((mx * 100.0).round() / 100.0)),
    ("min_us", Json::number((sorted[0] * 100.0).round() / 100.0)),
  ])
}

///|
fn bench_payload(
  payload : String,
  spec : @latticelog.ShredSpec,
  iters : Int32,
) -> Json raise @latticelog.DatalogError {
  let cold_samples : Array[Double] = []
  let mut last_verdict : Json = Json::null()
  for _ in 0..<iters {
    let t0 = @bench.monotonic_clock_start()
    last_verdict = evaluate_payload(payload, spec)
    cold_samples.push(@bench.monotonic_clock_end(t0))
  }
  let base_eng = @latticelog.Engine::new(
    config=@latticelog.EngineConfig::new(enable_provenance=true),
  )
  base_eng.load_program(guard_policy_program)
  let warm_samples : Array[Double] = []
  for _ in 0..<iters {
    let t0 = @bench.monotonic_clock_start()
    let eng = base_eng.fork()
    let _ = evaluate_with_engine(eng, payload, spec)
    warm_samples.push(@bench.monotonic_clock_end(t0))
  }
  j_obj([
    ("fresh_engine_us", summarize_samples_us(cold_samples)),
    ("fork_precompiled_us", summarize_samples_us(warm_samples)),
    ("sample_verdict", last_verdict),
  ])
}

///|
fn run_policy_error_verdict(err : @latticelog.DatalogError) -> Json {
  j_obj([
    ("decision", Json::string("escalate")),
    (
      "reason",
      Json::string(
        "Guardrail error (\{err.code()}): \{err.message()}. Escalating safely.",
      ),
    ),
    ("error", Json::string(err.format_diagnostic())),
  ])
}

///|
fn attach_collect_us(verdict : Json, collect_us : Double) -> Json {
  match verdict {
    Object(m) => {
      let out : Map[String, Json] = Map([])
      for k, v in m {
        out[k] = v
      }
      out["collect_us"] = Json::number((collect_us * 100.0).round() / 100.0)
      Json::object(out)
    }
    _ => verdict
  }
}

///|
fn evaluate_forked(
  base : @latticelog.Engine,
  payload : String,
  spec : @latticelog.ShredSpec,
) -> Json raise @latticelog.DatalogError {
  let eng = base.fork()
  evaluate_with_engine(eng, payload, spec)
}

///|
async fn eval_workspace_request(
  ws : String,
  req_text : String,
  spec : @latticelog.ShredSpec,
  deny_only~ : Bool = false,
  base_eng? : @latticelog.Engine,
) -> Json {
  let req_json = @json.parse(req_text) catch {
    err =>
      return j_obj([
        ("decision", Json::string("escalate")),
        ("reason", Json::string("Invalid ReviewRequest JSON: \{err}")),
      ])
  }
  let (payload_str, collect_us) = collect_workspace_payload(
    ws,
    req_json,
    deny_only~,
  )
  let res = match base_eng {
    Some(base) =>
      evaluate_forked(base, payload_str, spec) catch {
        err => run_policy_error_verdict(err)
      }
    None =>
      evaluate_payload(payload_str, spec) catch {
        err => run_policy_error_verdict(err)
      }
  }
  attach_collect_us(res, collect_us)
}

///|
/// Long-lived JSONL server mode: compiles `guard_policy_program` once at startup
/// and isolates every incoming line via `base_eng.fork()` in sub-millisecond time.
///
/// Supported line envelopes:
///   1) `{"workspace": "<dir>", "request": <ReviewRequest>, "deny_only"?: Bool}`
///   2) `{"request": ..., "facts": ...}` (pre-collected facts; direct fork() eval)
async fn serve_jsonl_loop(
  spec : @latticelog.ShredSpec,
  default_deny_only~ : Bool,
) -> Unit {
  let base_eng = @latticelog.Engine::new(
    config=@latticelog.EngineConfig::new(enable_provenance=true),
  )
  base_eng.load_program(guard_policy_program) catch {
    err => {
      @stdio.stdout.text.write(run_policy_error_verdict(err).stringify() + "\n")
      return
    }
  }
  while true {
    let line_opt = @stdio.stdin.text.read_line() catch { _ => None }
    match line_opt {
      None => break
      Some(raw_line) => {
        let line = raw_line.trim().to_owned()
        if line.is_empty() {
          continue
        }
        let parsed = @json.parse(line) catch {
          err => {
            let err_v = j_obj([
              ("decision", Json::string("escalate")),
              ("reason", Json::string("Invalid JSONL line: \{err}")),
            ])
            @stdio.stdout.text.write(err_v.stringify() + "\n")
            continue
          }
        }
        let verdict = match parsed {
          Object(m) if m.get("workspace") is Some(String(ws)) &&
            m.get("request") is Some(req_obj) => {
            let deny_only = match m.get("deny_only") {
              Some(True) => true
              Some(False) => false
              _ => default_deny_only
            }
            let (payload_str, collect_us) = collect_workspace_payload(
              ws,
              req_obj,
              deny_only~,
            )
            let res = evaluate_forked(base_eng, payload_str, spec) catch {
              err => run_policy_error_verdict(err)
            }
            attach_collect_us(res, collect_us)
          }
          Object(m) if m.get("facts") is Some(_) => {
            // Pre-collected `{request, facts}` line: pure fork() sub-ms path
            let effective_line = if default_deny_only {
              match m.get("facts") {
                Some(Object(fm)) => {
                  let new_fm : Map[String, Json] = Map([])
                  for k, v in fm {
                    new_fm[k] = v
                  }
                  new_fm["policy_mode"] = Json::string("deny_only")
                  let new_m : Map[String, Json] = Map([])
                  for k, v in m {
                    new_m[k] = v
                  }
                  new_m["facts"] = Json::object(new_fm)
                  Json::object(new_m).stringify()
                }
                _ => line
              }
            } else {
              line
            }
            evaluate_forked(base_eng, effective_line, spec) catch {
              err => run_policy_error_verdict(err)
            }
          }
          _ =>
            j_obj([
              ("decision", Json::string("escalate")),
              (
                "reason",
                Json::string(
                  "JSONL line must contain either {workspace, request} or {request, facts}.",
                ),
              ),
            ])
        }
        @stdio.stdout.text.write(verdict.stringify() + "\n")
      }
    }
  }
}

///|
async fn main {
  let raw_args = @env.args()
  let mut deny_only = false
  let pos : Array[String] = []
  for i = 1; i < raw_args.length(); i = i + 1 {
    let a = raw_args[i]
    if a == "--deny-only" {
      deny_only = true
    } else if a == "--with-repo-allow" {
      deny_only = false
    } else {
      pos.push(a)
    }
  }
  let spec = build_shred_spec()
  match pos {
    ["--validate"] => {
      let summary = @latticelog.validate_program(guard_policy_program) catch {
        err => {
          println(err.format_diagnostic())
          return
        }
      }
      println(
        j_obj([
          ("ok", Json::boolean(true)),
          ("relations", Json::number(summary.relations.length().to_double())),
          ("strata", Json::number(summary.strata.length().to_double())),
          ("rules", Json::number(summary.rule_count.to_double())),
        ]).stringify(),
      )
    }
    ["--serve-jsonl"] => serve_jsonl_loop(spec, default_deny_only=deny_only)
    ["--collect", ws, req_path] => {
      let req_text = @fs.read_text(req_path)
      let req_json = @json.parse(req_text) catch { _ => Json::null() }
      let (payload_str, _) = collect_workspace_payload(
        ws,
        req_json,
        deny_only~,
      )
      println(payload_str)
    }
    ["--eval-ws", ws, "--stdin"] => {
      let req_text = @stdio.stdin.text.read_all()
      let res = eval_workspace_request(ws, req_text, spec, deny_only~)
      println(res.stringify())
    }
    ["--eval-ws", ws, req_path] => {
      let req_text = @fs.read_text(req_path)
      let res = eval_workspace_request(ws, req_text, spec, deny_only~)
      println(res.stringify())
    }
    ["--bench", path, iters_s] => {
      let payload = @fs.read_text(path)
      let iters = parse_pos_int(iters_s)
      let res = bench_payload(payload, spec, iters) catch {
        err => run_policy_error_verdict(err)
      }
      println(res.stringify())
    }
    ["--stdin"] => {
      let payload = @stdio.stdin.text.read_all()
      let res = evaluate_payload(payload, spec) catch {
        err => run_policy_error_verdict(err)
      }
      println(res.stringify())
    }
    [path] => {
      let payload = @fs.read_text(path)
      let res = evaluate_payload(payload, spec) catch {
        err => run_policy_error_verdict(err)
      }
      println(res.stringify())
    }
    _ =>
      println(
        j_obj([
          ("decision", Json::string("escalate")),
          (
            "reason",
            Json::string(
              "Usage: guard [--deny-only|--with-repo-allow] (--eval-ws <ws> <req.json|--stdin> | --serve-jsonl | --collect <ws> <req.json> | --validate | <payload.json>)",
            ),
          ),
        ]).stringify(),
      )
  }
}
