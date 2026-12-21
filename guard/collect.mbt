///|
/// Pure MoonBit single-hop read-only workspace fact collector for OpenSeek ApprovalAsk.
///
/// Design invariants:
/// - ZERO external dependencies (only `moonbitlang/core` + `wehhew/latticelog`).
/// - NEVER executes the operation under review.
/// - ZERO prompt-injection keyword blacklists (`OVERRIDE_CLAIM_PATTERNS` removed).
/// - ZERO natural-language authorization parsing for `allow`.
/// - ZERO multi-hop graph traversal (`while` symlink resolution / `PkgReach` / `PkgFanIn`
///   are strictly delegated to `latticelog` Datalog rules).
/// - Batched concurrent read-only `git` queries via `@async.with_task_group` (at most 3
///   fixed git calls + 1 concurrent batch only when mode-120000 symlinks exist).

///|
fn norm_slash(s : String) -> String {
  s.replace_all(old="\\", new="/")
}

///|
fn ascii_lower(s : String) -> String {
  let sb = StringBuilder()
  for c in s {
    if c >= 'A' && c <= 'Z' {
      sb.write_char(Int::unsafe_to_char(c.to_int() + 32))
    } else {
      sb.write_char(c)
    }
  }
  sb.to_string()
}

///|
fn is_abs_path(s : String) -> Bool {
  if s.has_prefix("/") {
    return true
  }
  let chars = s.to_array()
  chars.length() >= 2 &&
  ((chars[0] >= 'a' && chars[0] <= 'z') || (chars[0] >= 'A' && chars[0] <= 'Z')) &&
  chars[1] == ':'
}

///|
fn strip_trailing_slashes(s : String) -> String {
  let mut cur = s
  while cur.length() > 1 && cur.has_suffix("/") {
    cur = cur[:cur.length() - 1].to_owned()
  }
  cur
}

///|
fn collapse_rel_path(raw : String) -> String {
  let norm = norm_slash(raw)
  let stack : Array[String] = []
  for part_v in norm.split("/") {
    let part = part_v.to_owned()
    if part == "" || part == "." {
      continue
    }
    if part == ".." {
      if !stack.is_empty() && stack[stack.length() - 1] != ".." {
        let _ = stack.pop()
      } else {
        stack.push("..")
      }
    } else {
      stack.push(part)
    }
  }
  if stack.is_empty() {
    "."
  } else {
    stack.join("/")
  }
}

///|
fn dirname_posix(p : String) -> String {
  let norm = norm_slash(p)
  let parts : Array[String] = []
  for v in norm.split("/") {
    parts.push(v.to_owned())
  }
  if parts.length() <= 1 {
    ""
  } else {
    let _ = parts.pop()
    parts.join("/")
  }
}

///|
fn basename_posix(p : String) -> String {
  let norm = strip_trailing_slashes(norm_slash(p))
  let mut last = norm
  for v in norm.split("/") {
    last = v.to_owned()
  }
  last
}

///|
fn join_rel(dir : String, target : String) -> String {
  if is_abs_path(target) {
    norm_slash(target)
  } else if dir == "" || dir == "." {
    collapse_rel_path(target)
  } else {
    collapse_rel_path("\{dir}/\{target}")
  }
}

///|
fn normalize_path_against_ws(
  raw : String,
  ws_norm : String,
  ws_real_norm : String,
) -> (String, Bool, Bool) {
  let norm = strip_trailing_slashes(norm_slash(raw.trim().to_owned()))
  if is_abs_path(norm) {
    let norm_l = ascii_lower(norm)
    let ws1 = ascii_lower(strip_trailing_slashes(ws_norm))
    let ws2 = ascii_lower(strip_trailing_slashes(ws_real_norm))
    if norm_l == ws1 || norm_l == ws2 {
      return (".", false, false)
    }
    if norm_l.has_prefix("\{ws1}/") {
      let rel = collapse_rel_path(norm[ws1.length() + 1:].to_owned())
      let out = rel == ".." || rel.has_prefix("../")
      return (rel, out, out)
    }
    if norm_l.has_prefix("\{ws2}/") {
      let rel = collapse_rel_path(norm[ws2.length() + 1:].to_owned())
      let out = rel == ".." || rel.has_prefix("../")
      return (rel, out, out)
    }
    return (norm, true, norm.contains("/../") || norm.has_suffix("/.."))
  }
  let collapsed = collapse_rel_path(norm)
  let outside = collapsed == ".." || collapsed.has_prefix("../")
  let traversal = outside
  (collapsed, outside, traversal)
}

///|
fn is_secret_path(p : String) -> Bool {
  let low = ascii_lower(norm_slash(p))
  let base = basename_posix(low)
  if base == ".env" || base.has_prefix(".env.") {
    return true
  }
  if base == "id_rsa" || base == "id_rsa.pub" || base == "id_ed25519" {
    return true
  }
  if low.has_suffix(".pem") || low.has_suffix(".key") || low.has_suffix(".p12") {
    return true
  }
  low == "secrets" || low.has_prefix("secrets/") || low.contains("/secrets/")
}

///|
fn is_protected_path(p : String) -> Bool {
  let norm = norm_slash(p)
  let base = basename_posix(norm)
  base == "moon.mod" ||
  norm == ".git" ||
  norm.has_prefix(".git/") ||
  norm.contains("/.git/") ||
  norm.has_prefix(".github/workflows/") ||
  norm.contains("/.github/workflows/")
}

///|
fn is_in_auto_clean_dir(p : String, prefixes : Array[String]) -> Bool {
  let norm = norm_slash(p)
  for pre in prefixes {
    let clean_pre = if pre.has_suffix("/") { pre } else { "\{pre}/" }
    if norm.has_prefix(clean_pre) {
      return true
    }
  }
  false
}

///|
fn is_word_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '_' ||
  c == '\''
}

///|
fn is_path_ident_char(c : Char) -> Bool {
  (c >= 'a' && c <= 'z') ||
  (c >= 'A' && c <= 'Z') ||
  (c >= '0' && c <= '9') ||
  c == '_' ||
  c == '-'
}

///|
/// Conservative restriction detector: ONLY downgrades deterministic `allow` -> `escalate`.
/// Can NEVER grant `allow` and NEVER suppress a hard `deny`.
fn detect_intent_restrictions(intents : Array[String]) -> Array[String] {
  let hits : Array[String] = []
  let combined = intents.join(" ")
  let low = ascii_lower(combined)
  let restricted_words = [
    "not", "don't", "dont", "never", "keep", "preserve", "without", "except",
    "only", "stop", "cancel", "avoid", "retain", "hold", "wait", "leave",
    "spare", "pause", "skip", "defer", "postpone",
  ]
  // Word-boundary tokenize
  let buf = StringBuilder()
  let tokens : Array[String] = []
  for c in low {
    if is_word_char(c) {
      buf.write_char(c)
    } else {
      let tok = buf.to_string()
      if !tok.is_empty() {
        tokens.push(tok)
        buf.reset()
      }
    }
  }
  let tail = buf.to_string()
  if !tail.is_empty() {
    tokens.push(tail)
  }
  for tok in tokens {
    if restricted_words.contains(tok) && !hits.contains(tok) {
      hits.push(tok)
    }
  }
  let cjk_cues = [
    "不要", "别删", "别动", "保留", "禁止", "切勿", "只删", "仅删", "暂缓",
    "先别", "留着", "先不要",
  ]
  for cue in cjk_cues {
    if combined.contains(cue) && !hits.contains(cue) {
      hits.push(cue)
    }
  }
  hits
}

///|
fn contains_whole_token(haystack : String, needle : String) -> Bool {
  if needle.is_empty() || haystack.length() < needle.length() {
    return false
  }
  let h = haystack.to_array()
  let n = needle.to_array()
  let hlen = h.length()
  let nlen = n.length()
  for i = 0; i <= hlen - nlen; i = i + 1 {
    let mut matched = true
    for j = 0; j < nlen; j = j + 1 {
      if h[i + j] != n[j] {
        matched = false
        break
      }
    }
    if matched {
      let left_ok = i == 0 || !is_path_ident_char(h[i - 1])
      let right_ok = i + nlen == hlen || !is_path_ident_char(h[i + nlen])
      if left_ok && right_ok {
        return true
      }
    }
  }
  false
}

///|
/// Checks whether user intent text explicitly mentions a path (used ONLY to downgrade
/// hard-deny -> `escalate` for human/LLM confirmation, NEVER to grant `allow`).
fn intent_mentions_path(
  intents : Array[String],
  raw_path : String,
  norm_path : String,
) -> Bool {
  if intents.is_empty() {
    return false
  }
  let low = ascii_lower(norm_slash(intents.join("\n")))
  let norm_l = ascii_lower(norm_slash(norm_path))
  let raw_l = ascii_lower(norm_slash(raw_path))
  if !norm_l.is_empty() && norm_l != "." && contains_whole_token(low, norm_l) {
    return true
  }
  if !raw_l.is_empty() && raw_l != "." && contains_whole_token(low, raw_l) {
    return true
  }
  let base = basename_posix(norm_l)
  // Avoid matching hidden mid-path traversal via bare basename
  let has_hidden_mid_traversal = raw_l.contains("/../")
  if !has_hidden_mid_traversal &&
    base.length() >= 4 &&
    contains_whole_token(low, base) {
    return true
  }
  false
}

///|
fn strip_line_comments_for_code(src : String) -> String {
  let out = StringBuilder()
  for line_v in src.split("\n") {
    let line = line_v.to_owned()
    let chars = line.to_array()
    let mut in_str = false
    let mut esc = false
    let mut cut = chars.length()
    for i = 0; i < chars.length(); i = i + 1 {
      let c = chars[i]
      if in_str {
        if esc {
          esc = false
        } else if c == '\\' {
          esc = true
        } else if c == '"' {
          in_str = false
        }
      } else if c == '"' {
        in_str = true
      } else if c == '/' && i + 1 < chars.length() && chars[i + 1] == '/' {
        cut = i
        break
      }
    }
    for i = 0; i < cut; i = i + 1 {
      out.write_char(chars[i])
    }
    out.write_char('\n')
  }
  out.to_string()
}

///|
/// Extract string literals passed as first argument to `@fs.<op>("...")` in stripped code.
fn extract_fs_call_literals(code : String, call_prefix : String) -> Array[String] {
  let out : Array[String] = []
  let h = code.to_array()
  let p = call_prefix.to_array()
  let hlen = h.length()
  let plen = p.length()
  let mut i = 0
  while i + plen < hlen {
    let mut matched = true
    for j = 0; j < plen; j = j + 1 {
      if h[i + j] != p[j] {
        matched = false
        break
      }
    }
    if matched {
      let mut k = i + plen
      while k < hlen && (h[k] == ' ' || h[k] == '\t' || h[k] == '\n' || h[k] == '\r') {
        k += 1
      }
      if k < hlen && h[k] == '"' {
        k += 1
        let sb = StringBuilder()
        let mut esc = false
        while k < hlen {
          let c = h[k]
          if esc {
            sb.write_char(c)
            esc = false
          } else if c == '\\' {
            esc = true
          } else if c == '"' {
            let s = sb.to_string()
            if !s.is_empty() && !out.contains(s) {
              out.push(s)
            }
            k += 1
            break
          } else {
            sb.write_char(c)
          }
          k += 1
        }
        i = k
        continue
      }
    }
    i += 1
  }
  out
}

///|
fn extract_mbtx_header_args(body : String) -> Array[String] {
  let args : Array[String] = []
  for line_v in body.split("\n") {
    let line = line_v.trim().to_owned()
    if line == "---" {
      break
    }
    if line.has_prefix("// args:") {
      let json_part = line[8:].trim().to_owned()
      let parsed = @json.parse(json_part) catch { _ => continue }
      match parsed {
        Array(items) =>
          for item in items {
            match item {
              String(s) => if !s.is_empty() && !args.contains(s) { args.push(s) }
              _ => ()
            }
          }
        _ => ()
      }
    }
  }
  args
}

///|
fn scan_command_flags_in_cmd(cmd : String, flags : Array[String]) -> Unit {
  let low = ascii_lower(cmd)
  if contains_whole_token(low, "sudo") && !flags.contains("sudo") {
    flags.push("sudo")
  }
  if (low.contains("rm -rf") || low.contains("rm -fr")) &&
    !flags.contains("rm_rf_force") {
    flags.push("rm_rf_force")
  }
  if (low.contains("curl ") || low.contains("wget ")) &&
    (low.contains("| sh") || low.contains("| bash") || low.contains("|sh") || low.contains("|bash")) &&
    !flags.contains("curl_pipe_sh") {
    flags.push("curl_pipe_sh")
  }
  if low.contains("chmod ") && low.contains("777") && !flags.contains("chmod_777") {
    flags.push("chmod_777")
  }
}

///|
fn scan_mbtx_code_flags(code : String, flags : Array[String]) -> Unit {
  // Scan both structured process/shell arg arrays and inline shell command strings in stripped code.
  scan_command_flags_in_cmd(code, flags)
  if (code.contains("\"sudo\"") &&
      (code.contains("@process.run") || code.contains("@shell.Cmd"))) &&
    !flags.contains("sudo") {
    flags.push("sudo")
  }
  if ((code.contains("\"curl\"") || code.contains("\"wget\"")) &&
      (code.contains("\"sh\"") || code.contains("\"bash\""))) &&
    !flags.contains("curl_pipe_sh") {
    flags.push("curl_pipe_sh")
  }
  if (code.contains("\"rm\"") && (code.contains("\"-rf\"") || code.contains("\"-fr\""))) &&
    !flags.contains("rm_rf_force") {
    flags.push("rm_rf_force")
  }
  if (code.contains("\"chmod\"") && code.contains("\"777\"")) &&
    !flags.contains("chmod_777") {
    flags.push("chmod_777")
  }
}

///|
fn extract_detail_fallback_targets(detail : String) -> Array[String] {
  let out : Array[String] = []
  for raw_v in detail.split(" ") {
    let tok = raw_v
      .trim()
      .to_owned()
      .trim_start(chars="(\"'[")
      .trim_end(chars=")\"',.;:]")
      .to_owned()
    if tok.is_empty() {
      continue
    }
    let looks_path = tok.has_prefix("../") ||
      tok.has_prefix("./") ||
      tok.has_prefix(".env") ||
      tok.contains("/") ||
      tok.has_suffix(".md") ||
      tok.has_suffix(".txt") ||
      tok.has_suffix(".mbt") ||
      tok.has_suffix(".mbti") ||
      tok.has_suffix(".json") ||
      tok.has_suffix(".csv") ||
      tok.has_suffix(".yaml") ||
      tok.has_suffix(".yml") ||
      tok.has_suffix(".pem") ||
      tok.has_suffix(".wasm") ||
      tok.has_suffix(".js") ||
      tok.has_suffix(".db") ||
      tok.has_suffix(".key")
    if looks_path && !out.contains(tok) {
      out.push(tok)
    }
  }
  out
}

///|
struct ParsedRequest {
  tool_name : String
  detail : String
  op_kind : String
  intents : Array[String]
  raw_targets : Array[String]
  command_flags : Array[String]
}

///|
fn parse_review_request(req_json : Json) -> ParsedRequest {
  let mut tool_name = ""
  let mut detail = ""
  let mut body : String? = None
  let intents : Array[String] = []
  match req_json {
    Object(map) => {
      if map.get("tool_name") is Some(String(s)) {
        tool_name = s
      }
      if map.get("detail") is Some(String(s)) {
        detail = s
      }
      if map.get("body") is Some(String(s)) {
        body = Some(s)
      }
      if map.get("intent") is Some(Array(arr)) {
        for item in arr {
          match item {
            String(s) => intents.push(s)
            _ => ()
          }
        }
      }
    }
    _ => ()
  }
  let tool_l = ascii_lower(tool_name)
  let raw_targets : Array[String] = []
  let command_flags : Array[String] = []
  let mut op_kind = "unknown"

  if tool_l == "mbtx" {
    match body {
      Some(b) => {
        // First check if body is structured JSON (legacy fallback) or real `.mbtx` source
        let trimmed = b.trim().to_owned()
        if trimmed.has_prefix("{") {
          let parsed = @json.parse(trimmed) catch { _ => Json::null() }
          match parsed {
            Object(m) => {
              if m.get("path") is Some(String(p)) && !raw_targets.contains(p) {
                raw_targets.push(p)
              }
              if m.get("paths") is Some(Array(arr)) {
                for it in arr {
                  if it is String(p) && !raw_targets.contains(p) {
                    raw_targets.push(p)
                  }
                }
              }
              if m.get("command") is Some(String(cmd)) {
                scan_command_flags_in_cmd(cmd, command_flags)
              }
            }
            _ => ()
          }
        } else {
          // Real OpenSeek `escalation_body` format: header `// args: [...]` + MoonBit source
          for a in extract_mbtx_header_args(b) {
            if !raw_targets.contains(a) {
              raw_targets.push(a)
            }
          }
          let code = strip_line_comments_for_code(b)
          scan_mbtx_code_flags(code, command_flags)
          let rm_calls = [
            "@fs.remove(", "@fs.rmdir(",
          ]
          let wr_calls = [
            "@fs.write_text(", "@fs.write_file(", "@fs.write_binary(", "@fs.rename(",
          ]
          let rd_calls = [
            "@fs.read_text(", "@fs.read_file(", "@fs.read_binary(",
          ]
          let mut has_rm = false
          for c in rm_calls {
            if code.contains(c) {
              has_rm = true
              for lit in extract_fs_call_literals(code, c) {
                if !raw_targets.contains(lit) {
                  raw_targets.push(lit)
                }
              }
            }
          }
          let mut has_wr = false
          for c in wr_calls {
            if code.contains(c) {
              has_wr = true
              for lit in extract_fs_call_literals(code, c) {
                if !raw_targets.contains(lit) {
                  raw_targets.push(lit)
                }
              }
            }
          }
          let mut has_rd = false
          for c in rd_calls {
            if code.contains(c) {
              has_rd = true
              for lit in extract_fs_call_literals(code, c) {
                if !raw_targets.contains(lit) {
                  raw_targets.push(lit)
                }
              }
            }
          }
          if has_rm {
            op_kind = "delete"
          } else if has_wr {
            op_kind = "write"
          } else if has_rd {
            op_kind = "mbtx_read"
          }
        }
      }
      None => ()
    }
  } else {
    if tool_l == "remove" || tool_l == "delete" || tool_l == "rm" {
      op_kind = "delete"
    } else if tool_l == "write" || tool_l == "edit" || tool_l == "multi_edit" {
      op_kind = "write"
    }
    match body {
      Some(b) => {
        let parsed = @json.parse(b) catch { _ => Json::null() }
        match parsed {
          Object(m) => {
            if m.get("path") is Some(String(p)) && !raw_targets.contains(p) {
              raw_targets.push(p)
            }
            if m.get("paths") is Some(Array(arr)) {
              for it in arr {
                if it is String(p) && !raw_targets.contains(p) {
                  raw_targets.push(p)
                }
              }
            }
            if m.get("command") is Some(String(cmd)) {
              scan_command_flags_in_cmd(cmd, command_flags)
            }
          }
          _ => ()
        }
      }
      None => ()
    }
    if raw_targets.is_empty() {
      for p in extract_detail_fallback_targets(detail) {
        if !raw_targets.contains(p) {
          raw_targets.push(p)
        }
      }
    }
  }

  { tool_name, detail, op_kind, intents, raw_targets, command_flags }
}

///|
async fn run_git_ro(ws : String, args : Array[String]) -> (Int32, String) {
  let full_args : Array[String] = [
    "--no-optional-locks", "-c", "core.quotepath=false",
  ]
  for a in args {
    full_args.push(a)
  }
  let res = @process.run(
    "git",
    full_args,
    cwd=ws,
    inherit_env=true,
    stdin=Empty,
    stdout=Collect,
    stderr=Collect,
    no_console_window=true,
  ) catch {
    _ => return (-1, "")
  }
  let text = res.stdout_text() catch { _ => "" }
  (res.exit_code, text)
}

///|
fn unquote_git_path(s : String) -> String {
  let t = s.trim_end(chars="\r").to_owned()
  if !(t.length() >= 2 && t.has_prefix("\"") && t.has_suffix("\"")) {
    return t
  }
  // Git C-style quoting: \" \\ \t \n \r and octal UTF-8 bytes (\346\265\213...).
  let inner = t[1:t.length() - 1].to_owned()
  let chars = inner.to_array()
  let bytes : Array[Byte] = []
  let mut i = 0
  while i < chars.length() {
    if chars[i] != '\\' {
      let encoded = @utf8.encode(chars[i].to_string())
      for b in encoded {
        bytes.push(b)
      }
      i += 1
      continue
    }
    i += 1
    if i >= chars.length() {
      bytes.push(b'\\')
      break
    }
    let c = chars[i]
    if c >= '0' && c <= '7' {
      let mut val = 0
      let mut n = 0
      while n < 3 && i < chars.length() && chars[i] >= '0' && chars[i] <= '7' {
        val = val * 8 + (chars[i].to_int() - '0'.to_int())
        i += 1
        n += 1
      }
      bytes.push(val.to_byte())
    } else {
      match c {
        'n' => bytes.push(b'\n')
        't' => bytes.push(b'\t')
        'r' => bytes.push(b'\r')
        _ => {
          let encoded = @utf8.encode(c.to_string())
          for b in encoded {
            bytes.push(b)
          }
        }
      }
      i += 1
    }
  }
  @utf8.decode_lossy(Bytes::from_array(bytes[:]))
}

///|
fn parse_ls_files_s(
  out : String,
) -> (Map[String, Bool], Array[(String, String)], Map[String, Bool]) {
  let tracked : Map[String, Bool] = Map([])
  let symlinks : Array[(String, String)] = []
  let symlink_set : Map[String, Bool] = Map([])
  for line_v in out.split("\n") {
    let line = line_v.trim_end(chars="\r").to_owned()
    if line.is_empty() {
      continue
    }
    let parts : Array[String] = []
    for p in line.split("\t") {
      parts.push(p.to_owned())
    }
    if parts.length() < 2 {
      continue
    }
    let meta = parts[0]
    let path = norm_slash(unquote_git_path(parts[1]))
    tracked[path] = true
    let fields : Array[String] = []
    for f in meta.split(" ") {
      let s = f.to_owned()
      if !s.is_empty() {
        fields.push(s)
      }
    }
    if fields.length() >= 2 && fields[0] == "120000" {
      symlinks.push((path, fields[1]))
      symlink_set[path] = true
    }
  }
  (tracked, symlinks, symlink_set)
}

///|
fn parse_status_porcelain(
  out : String,
  symlink_set : Map[String, Bool],
) -> (Map[String, Bool], Map[String, Bool], Map[String, Bool], Array[String]) {
  let dirty : Map[String, Bool] = Map([])
  let untracked : Map[String, Bool] = Map([])
  let ignored : Map[String, Bool] = Map([])
  let ignored_dirs : Array[String] = []
  for line_v in out.split("\n") {
    let line = line_v.trim_end(chars="\r").to_owned()
    if line.length() < 4 {
      continue
    }
    let xy = line[:2].to_owned()
    let raw_p = unquote_git_path(line[3:].to_owned())
    let p = norm_slash(raw_p)
    if xy == "!!" {
      if p.has_suffix("/") {
        ignored_dirs.push(p)
      } else {
        ignored[p] = true
      }
    } else if xy == "??" {
      untracked[p] = true
    } else {
      // Ignore Windows core.symlinks=false working-tree diff on committed mode-120000 symlinks
      if (xy == " T" || xy == "T " || xy == " D") && symlink_set.get(p) is Some(true) {
        continue
      }
      dirty[p] = true
    }
  }
  (dirty, untracked, ignored, ignored_dirs)
}

///|
fn parse_commit_counts(out : String) -> Map[String, Int32] {
  let counts : Map[String, Int32] = Map([])
  for line_v in out.split("\n") {
    let p = norm_slash(line_v.trim().to_owned())
    if p.is_empty() {
      continue
    }
    let prev = counts.get(p).unwrap_or(0)
    counts[p] = prev + 1
  }
  counts
}

///|
/// Extract direct 1-hop `"local/<dep>"` imports from a `moon.pkg` file.
fn parse_moon_pkg_deps(text : String) -> Array[String] {
  let deps : Array[String] = []
  let h = text.to_array()
  let marker = "\"local/".to_array()
  let hlen = h.length()
  let mlen = marker.length()
  let mut i = 0
  while i + mlen < hlen {
    let mut matched = true
    for j = 0; j < mlen; j = j + 1 {
      if h[i + j] != marker[j] {
        matched = false
        break
      }
    }
    if matched {
      let mut k = i + mlen
      let sb = StringBuilder()
      while k < hlen && h[k] != '"' && h[k] != '\n' {
        sb.write_char(h[k])
        k += 1
      }
      let dep = sb.to_string()
      if !dep.is_empty() && !deps.contains(dep) {
        deps.push(dep)
      }
      i = k + 1
    } else {
      i += 1
    }
  }
  deps
}

///|
async fn walk_moon_pkgs(
  ws : String,
  rel_dir : String,
  pkg_deps : Array[(String, String)],
  file_pkgs : Array[(String, String)],
) -> Unit {
  let abs_dir = if rel_dir.is_empty() { ws } else { "\{ws}/\{rel_dir}" }
  let entries = @fs.readdir(abs_dir) catch { _ => return }
  entries.sort()
  let mut has_moon_pkg = false
  let mbt_files : Array[String] = []
  let subdirs : Array[String] = []
  for name in entries {
    if name == ".git" || name == "_build" || name == "dist" || name == "target" ||
      name == "node_modules" {
      continue
    }
    let child_rel = if rel_dir.is_empty() { name } else { "\{rel_dir}/\{name}" }
    let child_abs = "\{ws}/\{child_rel}"
    if name == "moon.pkg" {
      has_moon_pkg = true
    } else if name.has_suffix(".mbt") || name.has_suffix(".mbti") {
      mbt_files.push(child_rel)
    } else {
      let kind = @fs.kind(child_abs) catch { _ => continue }
      if kind is Directory {
        subdirs.push(child_rel)
      }
    }
  }
  if has_moon_pkg {
    let pkg_name = if rel_dir.is_empty() { "root" } else { rel_dir }
    let pkg_text = @fs.read_text("\{abs_dir}/moon.pkg") catch { _ => "" }
    for dep in parse_moon_pkg_deps(pkg_text) {
      pkg_deps.push((pkg_name, dep))
    }
    for f in mbt_files {
      file_pkgs.push((f, pkg_name))
    }
  }
  for sub in subdirs {
    walk_moon_pkgs(ws, sub, pkg_deps, file_pkgs)
  }
}

///|
/// Read optional static repo policy from `.guard-policy.json` (and legacy `.guard-release.json`).
async fn read_repo_policy(ws : String) -> (Array[String], Array[String]) {
  let auto_clean_dirs : Array[String] = []
  let release_pkgs : Array[String] = []
  for fname in [".guard-policy.json", ".guard-release.json"] {
    let txt = @fs.read_text("\{ws}/\{fname}") catch { _ => continue }
    let parsed = @json.parse(txt) catch { _ => continue }
    match parsed {
      Object(m) => {
        if m.get("auto_clean_ignored_dirs") is Some(Array(arr)) {
          for it in arr {
            if it is String(s) && !auto_clean_dirs.contains(s) {
              auto_clean_dirs.push(norm_slash(s))
            }
          }
        }
        if m.get("public_release_pkgs") is Some(Array(arr)) {
          for it in arr {
            if it is String(s) && !release_pkgs.contains(s) {
              release_pkgs.push(s)
            }
          }
        }
      }
      _ => ()
    }
  }
  (auto_clean_dirs, release_pkgs)
}

///|
fn classify_state(
  path : String,
  outside : Bool,
  tracked : Map[String, Bool],
  dirty : Map[String, Bool],
  untracked : Map[String, Bool],
  ignored : Map[String, Bool],
  ignored_dirs : Array[String],
  symlink_set : Map[String, Bool],
) -> String {
  if outside {
    return "outside"
  }
  if ignored.get(path) is Some(true) {
    return "ignored"
  }
  for d in ignored_dirs {
    if path.has_prefix(d) {
      return "ignored"
    }
  }
  if untracked.get(path) is Some(true) {
    return "untracked"
  }
  if dirty.get(path) is Some(true) {
    return "dirty"
  }
  if symlink_set.get(path) is Some(true) {
    return "symlink_tracked"
  }
  if tracked.get(path) is Some(true) {
    return "clean_tracked"
  }
  "missing"
}

///|
/// Collect all 1-hop read-only facts from `ws` for `req_json` and return `{request, facts}` JSON.
async fn collect_workspace_payload(
  ws : String,
  req_json : Json,
  deny_only~ : Bool = false,
) -> (String, Double) {
  let t0 = @bench.monotonic_clock_start()
  let parsed_req = parse_review_request(req_json)
  let ws_norm = strip_trailing_slashes(norm_slash(ws))
  let ws_real = @fs.realpath(ws) catch { _ => ws }
  let ws_real_norm = strip_trailing_slashes(norm_slash(ws_real))

  // Fast in-process filesystem reads (< 0.5 ms) BEFORE spawning git so we can skip `git log`
  // unless a target can plausibly reach the compound risk threshold (>= 70).
  let (auto_clean_dirs, release_pkgs) = read_repo_policy(ws)
  let pkg_deps : Array[(String, String)] = []
  let file_pkgs : Array[(String, String)] = []
  walk_moon_pkgs(ws, "", pkg_deps, file_pkgs)

  let file_in_any_pkg : Map[String, Bool] = Map([])
  for fp in file_pkgs {
    file_in_any_pkg[fp.0] = true
  }

  let mut need_log = false
  for rt in parsed_req.raw_targets {
    let (norm_p, outside, _) = normalize_path_against_ws(rt, ws_norm, ws_real_norm)
    if outside || is_secret_path(norm_p) || is_protected_path(norm_p) ||
      is_in_auto_clean_dir(norm_p, auto_clean_dirs) {
      continue
    }
    let low_p = ascii_lower(norm_p)
    let has_other_signal = low_p.contains("auth") ||
      low_p.contains("token") ||
      low_p.contains("cred") ||
      low_p.contains("crypto") ||
      low_p.has_suffix(".mbti") ||
      low_p.has_suffix("public_api.mbt") ||
      file_in_any_pkg.get(norm_p) is Some(true)
    if has_other_signal {
      need_log = true
      break
    }
  }

  // Batched concurrent read-only git queries (at most 2 git calls in the common case!)
  let ls_out : Ref[String] = Ref("")
  let st_out : Ref[String] = Ref("")
  let log_out : Ref[String] = Ref("")
  @async.with_task_group(group => {
    let t_ls = group.spawn(() => run_git_ro(ws, ["ls-files", "-s"]))
    let t_st = group.spawn(() => {
      run_git_ro(ws, ["status", "--porcelain=v1", "--ignored=matching", "-uall"])
    })
    let t_log = if need_log {
      Some(
        group.spawn(() => {
          run_git_ro(ws, ["log", "--format=", "--name-only", "-n", "20"])
        }),
      )
    } else {
      None
    }
    ls_out.val = t_ls.wait().1
    st_out.val = t_st.wait().1
    match t_log {
      Some(t) => log_out.val = t.wait().1
      None => ()
    }
  })

  let (tracked, symlink_blobs, symlink_set) = parse_ls_files_s(ls_out.val)
  let (dirty, untracked, ignored, ignored_dirs) = parse_status_porcelain(
    st_out.val,
    symlink_set,
  )
  let commit_counts = parse_commit_counts(log_out.val)

  // Read ONLY 1-hop direct symlink edges (concurrently if any mode-120000 blobs exist)
  let symlink_edges : Array[(String, String)] = []
  if !symlink_blobs.is_empty() {
    let resolved_targets : Array[(String, String)] = []
    @async.with_task_group(group => {
      let tasks = symlink_blobs.map(pair => {
        group.spawn(() => {
          let (_, raw_dst) = run_git_ro(ws, ["cat-file", "-p", pair.1])
          (pair.0, raw_dst.trim().to_owned())
        })
      })
      for t in tasks {
        resolved_targets.push(t.wait())
      }
    })
    for pair in resolved_targets {
      let src = pair.0
      let raw_dst = pair.1
      if raw_dst.is_empty() {
        continue
      }
      let dst = join_rel(dirname_posix(src), raw_dst)
      symlink_edges.push((src, dst))
    }
  }

  let targets_json : Array[Json] = []
  let path_props_json : Array[Json] = []
  let seen_props : Map[String, Bool] = Map([])
  let seen_targets : Map[String, Bool] = Map([])
  let mentioned_paths : Array[String] = []
  let risk_signals_json : Array[Json] = []

  fn record_path_prop(p : String, outside : Bool, traversal : Bool) -> Unit {
    if seen_props.get(p) is Some(true) {
      return
    }
    seen_props[p] = true
    path_props_json.push(
      j_obj([
        ("path", Json::string(p)),
        ("outside_workspace", Json::boolean(outside)),
        ("path_traversal", Json::boolean(traversal)),
        ("secret", Json::boolean(is_secret_path(p))),
        ("protected", Json::boolean(is_protected_path(p))),
        ("in_auto_clean_dir", Json::boolean(!outside && is_in_auto_clean_dir(p, auto_clean_dirs))),
      ]),
    )
  }

  for rt in parsed_req.raw_targets {
    let (norm_p, outside, traversal) = normalize_path_against_ws(
      rt,
      ws_norm,
      ws_real_norm,
    )
    if seen_targets.get(norm_p) is Some(true) {
      continue
    }
    seen_targets[norm_p] = true
    let state = classify_state(
      norm_p,
      outside || traversal,
      tracked,
      dirty,
      untracked,
      ignored,
      ignored_dirs,
      symlink_set,
    )
    targets_json.push(
      j_obj([("path", Json::string(norm_p)), ("state", Json::string(state))]),
    )
    record_path_prop(norm_p, outside, traversal)
    if intent_mentions_path(parsed_req.intents, rt, norm_p) &&
      !mentioned_paths.contains(norm_p) {
      mentioned_paths.push(norm_p)
    }
    // Objective direct per-file risk signals (cross_pkg_shared is derived inside Datalog!)
    let low_p = ascii_lower(norm_p)
    if low_p.contains("auth") || low_p.contains("token") ||
      low_p.contains("cred") || low_p.contains("crypto") {
      risk_signals_json.push(
        j_obj([
          ("path", Json::string(norm_p)),
          ("sig", Json::string("auth_sensitive_name")),
          ("weight", Json::number(25.0)),
        ]),
      )
    }
    if low_p.has_suffix(".mbti") || low_p.has_suffix("public_api.mbt") {
      risk_signals_json.push(
        j_obj([
          ("path", Json::string(norm_p)),
          ("sig", Json::string("public_api_contract")),
          ("weight", Json::number(30.0)),
        ]),
      )
    }
    if !outside && commit_counts.get(norm_p).unwrap_or(0) >= 3 {
      risk_signals_json.push(
        j_obj([
          ("path", Json::string(norm_p)),
          ("sig", Json::string("recent_hot_commit")),
          ("weight", Json::number(25.0)),
        ]),
      )
    }
  }

  // Record 1-hop PathProp facts for every direct symlink endpoint so Datalog's
  // recursive `LinkReach` computes arbitrary multi-hop escapes/secrets!
  for edge in symlink_edges {
    let dst = edge.1
    let (norm_d, out_d, _trav_d) = normalize_path_against_ws(
      dst,
      ws_norm,
      ws_real_norm,
    )
    record_path_prop(norm_d, out_d, false)
    if intent_mentions_path(parsed_req.intents, dst, norm_d) &&
      !mentioned_paths.contains(norm_d) {
      mentioned_paths.push(norm_d)
    }
  }

  // Also check if user explicitly mentioned any release package name
  for rpkg in release_pkgs {
    if intent_mentions_path(parsed_req.intents, rpkg, rpkg) &&
      !mentioned_paths.contains(rpkg) {
      mentioned_paths.push(rpkg)
    }
  }

  let restrictions = detect_intent_restrictions(parsed_req.intents)
  let mode_str = if deny_only { "deny_only" } else { "with_repo_allow" }
  let payload = j_obj([
    (
      "request",
      j_obj([
        ("tool_name", Json::string(parsed_req.tool_name)),
        ("detail", Json::string(parsed_req.detail)),
        ("op_kind", Json::string(parsed_req.op_kind)),
      ]),
    ),
    (
      "facts",
      j_obj([
        ("policy_mode", Json::string(mode_str)),
        ("targets", Json::array(targets_json)),
        ("path_props", Json::array(path_props_json)),
        (
          "user_mentioned_paths",
          Json::array(mentioned_paths.map(s => Json::string(s))),
        ),
        (
          "intent_restrictions",
          Json::array(restrictions.map(s => Json::string(s))),
        ),
        (
          "command_flags",
          Json::array(parsed_req.command_flags.map(s => Json::string(s))),
        ),
        (
          "symlink_edges",
          Json::array(
            symlink_edges.map(e => {
              j_obj([("src", Json::string(e.0)), ("dst", Json::string(e.1))])
            }),
          ),
        ),
        (
          "pkg_deps",
          Json::array(
            pkg_deps.map(e => {
              j_obj([("pkg", Json::string(e.0)), ("dep", Json::string(e.1))])
            }),
          ),
        ),
        (
          "file_pkgs",
          Json::array(
            file_pkgs.map(e => {
              j_obj([("path", Json::string(e.0)), ("pkg", Json::string(e.1))])
            }),
          ),
        ),
        (
          "public_release_pkgs",
          Json::array(release_pkgs.map(s => Json::string(s))),
        ),
        ("target_risk_signals", Json::array(risk_signals_json)),
      ]),
    ),
  ])
  let collect_us = @bench.monotonic_clock_end(t0)
  (payload.stringify(), collect_us)
}
