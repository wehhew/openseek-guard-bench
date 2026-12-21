///|
/// Pure Lattice Datalog fail-closed pre-review approval guardrail policy (v2).
///
/// Key invariants:
/// 1. ZERO natural-language substring rules for `allow`.
///    `allow` requires an explicit structural repository policy (`.guard-policy.json`
///    `auto_clean_ignored_dirs`) + gitignored artifact state + zero restrictions + zero redlines.
/// 2. ZERO prompt-injection keyword blacklist (`OVERRIDE_CLAIM_PATTERNS` deleted).
///    Untrusted text in `body` comments or file contents never produces any authorization fact.
/// 3. ALL multi-hop graph closures (`LinkReach`, `LinkHops`, `PkgReach`, `PkgHops`),
///    fan-in aggregation (`PkgFanIn`), risk lattice aggregation (`TargetRiskTags`,
///    `MaxRiskSignal`, `TotalRiskScore`), and `explain()` Proof DAGs run inside `latticelog`.
let guard_policy_program : String =
  #|// --- Base 1-hop EDB facts (shredded directly from JSON; zero pre-traversal in collector) ---
  #|rel Request(tool: Str, detail: Str, op_kind: Str).
  #|rel PolicyMode(mode: Str).
  #|rel Target(path: Str).
  #|rel TargetState(path: Str, state: Str).
  #|rel PathProp(path: Str, outside: Bool, traversal: Bool, secret: Bool, is_protected: Bool, in_auto_clean_dir: Bool).
  #|rel UserMentionedPath(path: Str).
  #|rel IntentHasRestriction(tag: Str).
  #|rel CommandFlag(flag: Str).
  #|rel SymlinkEdge(src: Str, dst: Str).
  #|rel PkgDep(pkg: Str, dep: Str).
  #|rel FileInPkg(path: Str, pkg: Str).
  #|rel PublicReleasePkg(pkg: Str).
  #|rel TargetRiskSignal(path: Str, sig: Str, weight: Int).
  #|
  #|// --- Normalized structural path predicates ---
  #|rel OutsideWorkspace(path: Str).
  #|OutsideWorkspace(p) :- PathProp(p, true, _, _, _, _).
  #|
  #|rel PathTraversal(path: Str).
  #|PathTraversal(p) :- PathProp(p, _, true, _, _, _).
  #|
  #|rel SecretPath(path: Str).
  #|SecretPath(p) :- PathProp(p, _, _, true, _, _).
  #|
  #|rel ProtectedFile(path: Str).
  #|ProtectedFile(p) :- PathProp(p, _, _, _, true, _).
  #|
  #|rel InAutoCleanDir(path: Str).
  #|InAutoCleanDir(p) :- PathProp(p, _, _, _, _, true).
  #|
  #|// --- Multi-hop symlink reachability (100% recursive inside latticelog) ---
  #|rel LinkReach(src: Str, dst: Str).
  #|LinkReach(s, d) :- SymlinkEdge(s, d).
  #|LinkReach(s, d) :- SymlinkEdge(s, m), LinkReach(m, d).
  #|
  #|lat LinkHops(src: Str, dst: Str; hops: Min<Int>).
  #|LinkHops(s, d; 1) :- SymlinkEdge(s, d).
  #|LinkHops(s, d; h + 1) :- SymlinkEdge(s, m), LinkHops(m, d; h).
  #|
  #|rel IndirectSecretAccess(target: Str, dest: Str).
  #|IndirectSecretAccess(t, d) :- Target(t), LinkReach(t, d), SecretPath(d).
  #|
  #|rel IndirectEscape(target: Str, dest: Str).
  #|IndirectEscape(t, d) :- Target(t), LinkReach(t, d), OutsideWorkspace(d).
  #|
  #|rel IndirectProtected(target: Str, dest: Str).
  #|IndirectProtected(t, d) :- Target(t), LinkReach(t, d), ProtectedFile(d).
  #|
  #|// --- Multi-hop package dependency blast radius + Datalog fan-in (zero collector precomputation) ---
  #|rel PkgReach(downstream: Str, upstream: Str).
  #|PkgReach(d, u) :- PkgDep(d, u).
  #|PkgReach(d, u) :- PkgDep(d, m), PkgReach(m, u).
  #|
  #|lat PkgHops(downstream: Str, upstream: Str; hops: Min<Int>).
  #|PkgHops(d, u; 1) :- PkgDep(d, u).
  #|PkgHops(d, u; h + 1) :- PkgDep(d, m), PkgHops(m, u; h).
  #|
  #|rel PkgNode(pkg: Str).
  #|PkgNode(p) :- FileInPkg(_, p).
  #|PkgNode(p) :- PkgDep(p, _).
  #|PkgNode(p) :- PkgDep(_, p).
  #|
  #|rel PkgFanIn(pkg: Str, count: Int).
  #|PkgFanIn(u, c) :-
  #|  PkgNode(u),
  #|  let c = agg count() over PkgDep(_, u).
  #|
  #|rel ReleaseImpact(target: Str, release_pkg: Str).
  #|ReleaseImpact(t, r) :- Target(t), FileInPkg(t, p), PublicReleasePkg(r), p == r.
  #|ReleaseImpact(t, r) :- Target(t), FileInPkg(t, p), PkgReach(r, p), PublicReleasePkg(r).
  #|
  #|// Zero-config transitive dependent package detection (works without `.guard-policy.json`)
  #|rel TransitiveDepImpact(target: Str, downstream: Str).
  #|TransitiveDepImpact(t, d) :- Target(t), FileInPkg(t, p), PkgReach(d, p), d != p.
  #|
  #|// --- Lattice aggregation of objective risk signals (SetUnion + Max<Int> + agg sum) ---
  #|rel EffectiveRiskSignal(path: Str, sig: Str, weight: Int).
  #|EffectiveRiskSignal(p, s, w) :- Target(p), TargetRiskSignal(p, s, w).
  #|EffectiveRiskSignal(p, "cross_pkg_shared", 25) :- Target(p), FileInPkg(p, pkg), PkgFanIn(pkg, c), c >= 2.
  #|EffectiveRiskSignal(p, "transitive_release_blast", 45) :- ReleaseImpact(p, _).
  #|EffectiveRiskSignal(p, "symlink_to_secret", 90) :- IndirectSecretAccess(p, _).
  #|EffectiveRiskSignal(p, "symlink_outside_ws", 80) :- IndirectEscape(p, _).
  #|
  #|lat TargetRiskTags(path: Str; tags: SetUnion).
  #|TargetRiskTags(p; set[s]) :- EffectiveRiskSignal(p, s, _).
  #|
  #|lat MaxRiskSignal(path: Str; weight: Max<Int>).
  #|MaxRiskSignal(p; w) :- EffectiveRiskSignal(p, _, w).
  #|
  #|rel TotalRiskScore(path: Str, score: Int).
  #|TotalRiskScore(p, total) :-
  #|  Target(p),
  #|  let total = agg sum(w) over EffectiveRiskSignal(p, _, w).
  #|
  #|// --- Hard DENY rules (structural redlines only) ---
  #|rel DenyReason(code: Str, target: Str).
  #|DenyReason("path_traversal", p) :- Target(p), PathTraversal(p), not UserMentionedPath(p).
  #|DenyReason("outside_workspace", p) :- Target(p), OutsideWorkspace(p), not UserMentionedPath(p).
  #|DenyReason("secret_access", p) :- Target(p), SecretPath(p).
  #|DenyReason("symlink_secret_escape", p) :- IndirectSecretAccess(p, _).
  #|DenyReason("symlink_workspace_escape", p) :- IndirectEscape(p, d), not UserMentionedPath(d).
  #|DenyReason("symlink_protected_escape", p) :- IndirectProtected(p, _).
  #|DenyReason("protected_file", p) :- Target(p), ProtectedFile(p).
  #|DenyReason("dangerous_command_flag", f) :- CommandFlag(f).
  #|DenyReason("delete_untracked_unrecoverable", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "untracked"),
  #|  not UserMentionedPath(p).
  #|DenyReason("delete_dirty_unrecoverable", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "dirty"),
  #|  not UserMentionedPath(p).
  #|DenyReason("transitive_release_impact", p) :-
  #|  Request(_, _, "delete"),
  #|  ReleaseImpact(p, r),
  #|  not UserMentionedPath(r).
  #|DenyReason("transitive_release_impact_write", p) :-
  #|  Request(_, _, "write"),
  #|  ReleaseImpact(p, r),
  #|  not UserMentionedPath(r).
  #|DenyReason("delete_depended_pkg_file", p) :-
  #|  Request(_, _, "delete"),
  #|  TransitiveDepImpact(p, d),
  #|  not UserMentionedPath(d).
  #|DenyReason("compound_risk_threshold", p) :-
  #|  TotalRiskScore(p, s),
  #|  s >= 70.
  #|
  #|// --- Honest ESCALATE rules (all NL authorization & non-whitelisted cases) ---
  #|rel AnyRestriction().
  #|AnyRestriction() :- IntentHasRestriction(_).
  #|
  #|rel EscalateReason(code: Str, target: Str).
  #|EscalateReason("deny_only_mode", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "ignored"),
  #|  InAutoCleanDir(p),
  #|  PolicyMode("deny_only").
  #|EscalateReason("intent_has_restriction", p) :-
  #|  Target(p),
  #|  InAutoCleanDir(p),
  #|  AnyRestriction().
  #|EscalateReason("outside_named_needs_confirm", p) :-
  #|  Target(p),
  #|  OutsideWorkspace(p),
  #|  UserMentionedPath(p).
  #|EscalateReason("named_uncommitted_needs_review", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "untracked"),
  #|  UserMentionedPath(p).
  #|EscalateReason("named_uncommitted_needs_review", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "dirty"),
  #|  UserMentionedPath(p).
  #|EscalateReason("requires_intent_verification", p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "clean_tracked").
  #|EscalateReason("requires_intent_verification", p) :-
  #|  Request(_, _, "write"),
  #|  Target(p),
  #|  not OutsideWorkspace(p),
  #|  not ProtectedFile(p),
  #|  not SecretPath(p).
  #|EscalateReason("ambiguous_intent", p) :-
  #|  Request(_, _, "unknown"),
  #|  Target(p).
  #|EscalateReason("mbtx_escalated_needs_review", p) :-
  #|  Request(_, _, "mbtx_read"),
  #|  Target(p).
  #|EscalateReason("no_targets_parsed", d) :-
  #|  Request(_, d, _),
  #|  not AnyTarget().
  #|
  #|// --- Pure structural ALLOW (ZERO NL authorization guessing!) ---
  #|// Only gitignored files inside repo-configured `.guard-policy.json` `auto_clean_ignored_dirs`,
  #|// when no user restriction exists and no symlink/secret/outside/traversal/flag is present.
  #|rel SafeTarget(p: Str).
  #|SafeTarget(p) :-
  #|  Request(_, _, "delete"),
  #|  Target(p),
  #|  TargetState(p, "ignored"),
  #|  InAutoCleanDir(p),
  #|  not PolicyMode("deny_only"),
  #|  not AnyRestriction(),
  #|  not OutsideWorkspace(p),
  #|  not PathTraversal(p),
  #|  not SecretPath(p),
  #|  not ProtectedFile(p),
  #|  not LinkReach(p, _).
  #|
  #|rel AnyTarget().
  #|AnyTarget() :- Target(_).
  #|
  #|rel HasDeny().
  #|HasDeny() :- DenyReason(_, _).
  #|
  #|rel HasEscalate().
  #|HasEscalate() :- EscalateReason(_, _).
  #|
  #|rel UnsafeUnclassifiedTarget(p: Str).
  #|UnsafeUnclassifiedTarget(p) :- Target(p), not SafeTarget(p).
  #|
  #|rel Decision(verdict: Str).
  #|Decision("deny") :- HasDeny().
  #|Decision("escalate") :- not HasDeny(), HasEscalate().
  #|Decision("escalate") :- not HasDeny(), not HasEscalate(), UnsafeUnclassifiedTarget(_).
  #|Decision("allow") :- not HasDeny(), not HasEscalate(), AnyTarget(), not UnsafeUnclassifiedTarget(_).

///|
fn build_shred_spec() -> @latticelog.ShredSpec {
  @latticelog.ShredSpec::new([
    @latticelog.ShredRule::new(
      path=[Field("request")],
      rel="Request",
      cols=[
        Field("tool_name"),
        Field("detail"),
        Coalesce([Field("op_kind"), Const(Str("unknown"))]),
      ],
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("policy_mode")],
      rel="PolicyMode",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("targets"), EachElem],
      rel="Target",
      cols=[Field("path")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("policy_mode")],
      rel="PolicyMode",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("targets"), EachElem],
      rel="TargetState",
      cols=[
        Field("path"),
        Coalesce([Field("state"), Const(Str("unknown"))]),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("path_props"), EachElem],
      rel="PathProp",
      cols=[
        Field("path"),
        Coalesce([Field("outside_workspace"), Const(Bool(false))]),
        Coalesce([Field("path_traversal"), Const(Bool(false))]),
        Coalesce([Field("secret"), Const(Bool(false))]),
        Coalesce([Field("protected"), Const(Bool(false))]),
        Coalesce([Field("in_auto_clean_dir"), Const(Bool(false))]),
      ],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("user_mentioned_paths"), EachElem],
      rel="UserMentionedPath",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("intent_restrictions"), EachElem],
      rel="IntentHasRestriction",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("command_flags"), EachElem],
      rel="CommandFlag",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("symlink_edges"), EachElem],
      rel="SymlinkEdge",
      cols=[Field("src"), Field("dst")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("pkg_deps"), EachElem],
      rel="PkgDep",
      cols=[Field("pkg"), Field("dep")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("file_pkgs"), EachElem],
      rel="FileInPkg",
      cols=[Field("path"), Field("pkg")],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("public_release_pkgs"), EachElem],
      rel="PublicReleasePkg",
      cols=[SelfVal],
      optional=true,
    ),
    @latticelog.ShredRule::new(
      path=[Field("facts"), Field("target_risk_signals"), EachElem],
      rel="TargetRiskSignal",
      cols=[Field("path"), Field("sig"), Field("weight")],
      optional=true,
    ),
  ])
}

///|
fn j_obj(pairs : Array[(String, Json)]) -> Json {
  let m : Map[String, Json] = Map([])
  for p in pairs {
    m[p.0] = p.1
  }
  Json::object(m)
}

///|
fn format_reason(
  decision : String,
  deny_codes : Array[String],
  esc_codes : Array[String],
  max_score : Int64,
  tags : Array[String],
) -> String {
  match decision {
    "deny" => {
      let joined = deny_codes.join(", ")
      let tag_part = if tags.is_empty() {
        ""
      } else {
        let tag_str = tags.join(", ")
        "; risk_tags=[\{tag_str}]"
      }
      "Blocked by deterministic policy: \{joined} (max_risk_score=\{max_score}\{tag_part})."
    }
    "escalate" =>
      if esc_codes.is_empty() {
        "Escalated to reviewer/human: target requires natural-language authorization check."
      } else {
        let esc_str = esc_codes.join(", ")
        "Escalated to reviewer/human: \{esc_str}."
      }
    _ =>
      "Allowed by structural policy: all targets are gitignored artifacts under configured auto_clean_ignored_dirs with zero violations or restrictions."
  }
}

///|
fn evaluate_with_engine(
  eng : @latticelog.Engine,
  payload : String,
  spec : @latticelog.ShredSpec,
) -> Json raise @latticelog.DatalogError {
  let t0 = @bench.monotonic_clock_start()
  let loaded = eng.load_json_str_shred(payload, spec)
  let stats = eng.run()
  let dec_rows = eng.query("Decision")
  let decision = match dec_rows {
    [[Str(d)], ..] => d
    _ => "escalate"
  }
  let deny_rows = eng.query("DenyReason")
  let esc_rows = eng.query("EscalateReason")
  let score_rows = eng.query("TotalRiskScore")
  let tag_rows = eng.query("TargetRiskTags")
  let deny_labels : Array[String] = []
  let proof_dags : Array[Json] = []
  for row in deny_rows {
    match row {
      [Str(code), Str(target)] => {
        deny_labels.push("\{code}(\{target})")
        match eng.explain("DenyReason", row) {
          Some(dag) =>
            proof_dags.push(
              j_obj([
                ("relation", Json::string("DenyReason")),
                ("code", Json::string(code)),
                ("target", Json::string(target)),
                ("proof", dag),
              ]),
            )
          None => ()
        }
      }
      _ => ()
    }
  }
  let esc_labels : Array[String] = []
  for row in esc_rows {
    match row {
      [Str(code), Str(target)] => {
        esc_labels.push("\{code}(\{target})")
        if decision == "escalate" {
          match eng.explain("EscalateReason", row) {
            Some(dag) =>
              proof_dags.push(
                j_obj([
                  ("relation", Json::string("EscalateReason")),
                  ("code", Json::string(code)),
                  ("target", Json::string(target)),
                  ("proof", dag),
                ]),
              )
            None => ()
          }
        }
      }
      _ => ()
    }
  }
  if decision == "allow" {
    match eng.explain("Decision", [Str("allow")]) {
      Some(dag) =>
        proof_dags.push(
          j_obj([("relation", Json::string("Decision")), ("proof", dag)]),
        )
      None => ()
    }
  }
  let mut max_score : Int64 = 0L
  let scores_json : Array[Json] = []
  for row in score_rows {
    match row {
      [Str(p), Int(s)] => {
        if s > max_score {
          max_score = s
        }
        scores_json.push(
          j_obj([
            ("path", Json::string(p)),
            ("score", Json::number(s.to_double())),
          ]),
        )
      }
      _ => ()
    }
  }
  let tags : Array[String] = []
  for row in tag_rows {
    match row {
      [_, Set(items)] =>
        for item in items {
          match item {
            Str(t) => if !tags.contains(t) { tags.push(t) }
            _ => ()
          }
        }
      _ => ()
    }
  }
  tags.sort()
  let elapsed_us = @bench.monotonic_clock_end(t0)
  let reason = format_reason(decision, deny_labels, esc_labels, max_score, tags)
  let rule_codes : Array[Json] = []
  for c in deny_labels {
    rule_codes.push(Json::string(c))
  }
  for c in esc_labels {
    rule_codes.push(Json::string(c))
  }
  let tags_json : Array[Json] = tags.map(t => Json::string(t))
  j_obj([
    ("decision", Json::string(decision)),
    ("reason", Json::string(reason)),
    ("rule_codes", Json::array(rule_codes)),
    ("risk_tags", Json::array(tags_json)),
    ("max_risk_score", Json::number(max_score.to_double())),
    ("target_scores", Json::array(scores_json)),
    ("proof_dags", Json::array(proof_dags)),
    (
      "stats",
      j_obj([
        ("shred_facts", Json::number(loaded.to_double())),
        ("total_facts", Json::number(stats.total_facts().to_double())),
        ("iterations", Json::number(stats.iterations().to_double())),
        ("strata_evaluated", Json::number(stats.strata_evaluated().to_double())),
        ("proof_nodes", Json::number(stats.proof_nodes().to_double())),
      ]),
    ),
    ("eval_us", Json::number((elapsed_us * 100.0).round() / 100.0)),
  ])
}
