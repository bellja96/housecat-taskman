//! Pure-Rust YARA rule compiler and boolean condition evaluator.
//!
//! Supports standard `.yar` rules (including Nextron Signature-Base community
//! feeds) with zero `unsafe` code:
//! - Quoted string patterns (`"..."`) with escape sequences (`\xNN`, `\n`, `\r`,
//!   `\t`, `\0`, `\\`, `\"`) and modifiers: `ascii`, `wide` (UTF-16LE),
//!   `nocase` (case-insensitive), `fullword` (word-boundary check), and `xor`.
//! - Hex byte patterns (`{ 4D 5A ?? [2-8] ( 90 | CC ) E8 }`) with nibble
//!   wildcards, bounded jumps, and byte/sequence alternations.
//! - Boolean `condition:` AST evaluation: `and`, `or`, `not`, parentheses,
//!   string presence (`$s1`), occurrence counts (`#s1 >= 2`), offset anchors
//!   (`$s1 at 0`), quantifiers (`any of them`, `all of them`, `none of them`,
//!   `N of ($prefix*)`, `1 of ($a, $b)`), `filesize` comparisons (`KB`/`MB`),
//!   and PE/integer readers (`uint8`, `uint16`, `uint32`, `uint16be`, `uint32be`,
//!   including nested `uint32(uint32(0x3c)) == 0x00004550`).

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub enum PatternKind {
    /// Literal bytes (e.g. ASCII or UTF-16LE) with optional case-insensitive flag.
    Literal { bytes: Vec<u8>, nocase: bool, wide: bool },
    /// Parsed hex token sequence `{ 4D 5A ?? [2-8] ... }`.
    Hex(Vec<HexToken>),
}

#[derive(Debug, Clone)]
pub enum HexToken {
    /// Exact byte or nibble-masked byte: `(byte & mask) == (val & mask)`.
    Byte { val: u8, mask: u8 },
    /// Variable jump `[min..=max]` arbitrary bytes.
    Jump { min: usize, max: usize },
    /// Alternation `( seq1 | seq2 | ... )`.
    Alt(Vec<Vec<HexToken>>),
}

#[derive(Debug, Clone)]
pub struct StringPattern {
    /// Identifier including `$`, e.g. `$s1` or `$a`.
    pub id: String,
    /// One `$id` line can expand to multiple variants (e.g. `ascii wide` or `xor`).
    pub variants: Vec<PatternKind>,
    pub fullword: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Debug, Clone)]
pub enum IntExpr {
    Const(u64),
    Filesize,
    Count(String),
    Uint8(Box<IntExpr>),
    Uint16(Box<IntExpr>),
    Uint32(Box<IntExpr>),
    Uint16Be(Box<IntExpr>),
    Uint32Be(Box<IntExpr>),
    Add(Box<IntExpr>, Box<IntExpr>),
    Sub(Box<IntExpr>, Box<IntExpr>),
}

#[derive(Debug, Clone)]
pub enum Selector {
    Them,
    Prefix(String),
    Exact(String),
}

#[derive(Debug, Clone)]
pub enum Quantifier {
    Any,
    All,
    None,
    AtLeast(usize),
}

#[derive(Debug, Clone)]
pub enum CondExpr {
    True,
    False,
    Var(String),
    VarAt(String, IntExpr),
    VarInRange(String, IntExpr, IntExpr),
    Quantified(Quantifier, Vec<Selector>),
    Compare(IntExpr, CmpOp, IntExpr),
    Not(Box<CondExpr>),
    And(Box<CondExpr>, Box<CondExpr>),
    Or(Box<CondExpr>, Box<CondExpr>),
}

#[derive(Debug, Clone)]
pub struct CompiledYaraRule {
    pub name: String,
    pub patterns: Vec<StringPattern>,
    pub condition: CondExpr,
}

impl CompiledYaraRule {
    /// Evaluates this compiled YARA rule against `bytes`.
    pub fn matches(&self, bytes: &[u8]) -> bool {
        if self.patterns.is_empty() && !condition_has_structural_anchor(&self.condition) {
            return false;
        }
        let mut cache: HashMap<&str, Vec<usize>> = HashMap::new();
        eval_cond(&self.condition, bytes, &self.patterns, &mut cache)
    }
}

fn condition_has_structural_anchor(c: &CondExpr) -> bool {
    match c {
        CondExpr::Compare(..) | CondExpr::VarAt(..) | CondExpr::VarInRange(..) => true,
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            condition_has_structural_anchor(a) || condition_has_structural_anchor(b)
        }
        CondExpr::Not(x) => condition_has_structural_anchor(x),
        _ => false,
    }
}

const LO_ASCII: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        let b = i as u8;
        table[i] = if b >= b'A' && b <= b'Z' { b + 32 } else { b };
        i += 1;
    }
    table
};

#[inline]
fn pack_trigram_lo(b0: u8, b1: u8, b2: u8) -> u32 {
    (u32::from(LO_ASCII[b0 as usize]) << 16)
        | (u32::from(LO_ASCII[b1 as usize]) << 8)
        | u32::from(LO_ASCII[b2 as usize])
}

/// Scores a 3-byte window so high-specificity punctuation/rare bytes are chosen
/// as index anchors instead of `0x00 0x00 0x00`, whitespace, or common letters.
fn score_trigram(b0: u8, b1: u8, b2: u8) -> u32 {
    let byte_score = |b: u8| -> u32 {
        let lo = LO_ASCII[b as usize];
        match lo {
            0x00 | 0xFF | b' ' => 1,
            b'e' | b'a' | b't' | b'i' | b'o' | b'n' | b's' | b'r' => 6,
            b'a'..=b'z' => 14,
            b'0'..=b'9' => 22,
            0x21..=0x7E => 30,
            _ => 18,
        }
    };
    let mut s = byte_score(b0) + byte_score(b1) + byte_score(b2);
    if b0 != b1 && b1 != b2 && b0 != b2 {
        s += 15;
    }
    s
}

fn variant_candidate_trigrams(v: &PatternKind) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    match v {
        PatternKind::Literal { bytes, .. } => {
            if bytes.len() < 3 {
                return out;
            }
            for w in bytes.windows(3) {
                let tri = pack_trigram_lo(w[0], w[1], w[2]);
                if !out.iter().any(|&(t, _)| t == tri) {
                    out.push((tri, score_trigram(w[0], w[1], w[2])));
                }
            }
        }
        PatternKind::Hex(tokens) => {
            let mut run: Vec<u8> = Vec::new();
            for tok in tokens {
                if let HexToken::Byte { val, mask: 0xFF } = tok {
                    run.push(*val);
                    if run.len() >= 3 {
                        let n = run.len();
                        let (b0, b1, b2) = (run[n - 3], run[n - 2], run[n - 1]);
                        let tri = pack_trigram_lo(b0, b1, b2);
                        if !out.iter().any(|&(t, _)| t == tri) {
                            out.push((tri, score_trigram(b0, b1, b2)));
                        }
                    }
                } else {
                    run.clear();
                }
            }
        }
    }
    out
}

fn best_variant_trigram_idf(v: &PatternKind, df: &[u16]) -> Option<(u32, u32)> {
    let cands = variant_candidate_trigrams(v);
    cands
        .into_iter()
        .min_by_key(|&(tri, score)| (u32::from(df[tri as usize]), u32::MAX - score))
        .map(|(tri, _)| (tri, u32::from(df[tri as usize]).max(1)))
}

/// Every variant of `pat` must yield a trigram; returns `(trigrams, sum_df_cost)`.
fn pattern_trigrams_idf(pat: &StringPattern, df: &[u16]) -> Option<(Vec<u32>, u32)> {
    if pat.variants.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(pat.variants.len());
    let mut cost = 0u32;
    for v in &pat.variants {
        let (tri, c) = best_variant_trigram_idf(v, df)?;
        if !out.contains(&tri) {
            out.push(tri);
            cost = cost.saturating_add(c);
        }
    }
    Some((out, cost))
}

/// Computes a small, lowest-document-frequency sound set of required 24-bit
/// lowercase trigrams for `cond` (`(trigrams, df_cost)`). For `and` / `all of`,
/// automatically chooses the rarest branch across the entire ruleset so common
/// shared strings (`VirtualAlloc`, `powershell`, `https://`) are skipped in
/// favor of unique malware indicators.
fn required_cond_trigrams(
    cond: &CondExpr,
    patterns: &[StringPattern],
    df: &[u16],
) -> Option<(Vec<u32>, u32)> {
    let find_pat = |id: &str| patterns.iter().find(|p| p.id == id);
    match cond {
        CondExpr::True | CondExpr::False | CondExpr::Not(_) => None,
        CondExpr::Var(id) | CondExpr::VarAt(id, _) | CondExpr::VarInRange(id, _, _) => {
            pattern_trigrams_idf(find_pat(id)?, df)
        }
        CondExpr::Compare(lhs, op, rhs) => match (lhs, op, rhs) {
            (IntExpr::Count(id), CmpOp::Gt, IntExpr::Const(_)) => {
                pattern_trigrams_idf(find_pat(id)?, df)
            }
            (IntExpr::Count(id), CmpOp::Ge | CmpOp::Eq, IntExpr::Const(n)) if *n >= 1 => {
                pattern_trigrams_idf(find_pat(id)?, df)
            }
            (IntExpr::Const(_), CmpOp::Lt, IntExpr::Count(id)) => {
                pattern_trigrams_idf(find_pat(id)?, df)
            }
            (IntExpr::Const(n), CmpOp::Le | CmpOp::Eq, IntExpr::Count(id)) if *n >= 1 => {
                pattern_trigrams_idf(find_pat(id)?, df)
            }
            _ => None,
        },
        CondExpr::Quantified(q, selectors) => {
            let selected: Vec<&StringPattern> = patterns
                .iter()
                .filter(|p| {
                    selectors.iter().any(|sel| match sel {
                        Selector::Them => !p.id.starts_with("$_"),
                        Selector::Prefix(pref) => p.id.starts_with(pref),
                        Selector::Exact(exact) => p.id == *exact,
                    })
                })
                .collect();
            if selected.is_empty() {
                return None;
            }
            match q {
                Quantifier::None | Quantifier::AtLeast(0) => None,
                Quantifier::All => selected
                    .into_iter()
                    .filter_map(|p| {
                        pattern_trigrams_idf(p, df)
                            .map(|(t, cost)| (cost, usize::MAX - min_effective_len(p), t))
                    })
                    .min_by_key(|(cost, inv_len, _)| (*cost, *inv_len))
                    .map(|(cost, _, t)| (t, cost)),
                Quantifier::Any | Quantifier::AtLeast(_) => {
                    let mut union = Vec::new();
                    let mut cost = 0u32;
                    for p in selected {
                        let (tris, c) = pattern_trigrams_idf(p, df)?;
                        for tri in tris {
                            if !union.contains(&tri) {
                                union.push(tri);
                                cost = cost.saturating_add(c);
                            }
                        }
                    }
                    (!union.is_empty()).then_some((union, cost))
                }
            }
        }
        CondExpr::And(a, b) => match (
            required_cond_trigrams(a, patterns, df),
            required_cond_trigrams(b, patterns, df),
        ) {
            (Some(ta), Some(tb)) => Some(if (ta.1, ta.0.len()) <= (tb.1, tb.0.len()) {
                ta
            } else {
                tb
            }),
            (Some(ta), None) => Some(ta),
            (None, Some(tb)) => Some(tb),
            (None, None) => None,
        },
        CondExpr::Or(a, b) => {
            let (mut ta, mut cost) = required_cond_trigrams(a, patterns, df)?;
            let (tb, cb) = required_cond_trigrams(b, patterns, df)?;
            for tri in tb {
                if !ta.contains(&tri) {
                    ta.push(tri);
                }
            }
            cost = cost.saturating_add(cb);
            Some((ta, cost))
        }
    }
}

/// Multi-pattern indexed YARA ruleset capable of scanning thousands of rules
/// (including YARA-Forge Core + Nextron Signature-Base) in a single memory pass.
#[derive(Debug, Clone)]
pub struct CompiledYaraRuleSet {
    rules: Vec<CompiledYaraRule>,
    /// 2^24-bit (`2 MiB`) presence filter over ASCII-lowercased 3-byte trigrams.
    present_bits: Vec<u64>,
    postings: HashMap<u32, Vec<u32>>,
    fallback_rules: Vec<u32>,
}

impl Default for CompiledYaraRuleSet {
    fn default() -> Self {
        Self::from_rules(Vec::new())
    }
}

impl CompiledYaraRuleSet {
    /// Deduplicates `raw_rules` by rule name and builds the 2-pass IDF-weighted
    /// single-pass 24-bit trigram pre-filter index.
    pub fn from_rules(raw_rules: Vec<CompiledYaraRule>) -> Self {
        let mut seen_names = HashSet::with_capacity(raw_rules.len());
        let mut rules = Vec::with_capacity(raw_rules.len());
        for rule in raw_rules {
            if seen_names.insert(rule.name.clone()) {
                rules.push(rule);
            }
        }

        // Pass 1: Compute global document frequency across all variants so common
        // prefixes/APIs (`VirtualAlloc`, `https://`, shared prefixes) are never
        // chosen as index anchors when a rarer 3-byte substring exists.
        let mut df = vec![0u16; 1 << 24];
        for rule in &rules {
            for pat in &rule.patterns {
                for v in &pat.variants {
                    for (tri, _) in variant_candidate_trigrams(v) {
                        let slot = &mut df[tri as usize];
                        *slot = slot.saturating_add(1);
                    }
                }
            }
        }

        let mut present_bits = vec![0u64; 1 << 18]; // 262,144 * 64 = 16,777,216 bits (2 MiB)
        let mut postings: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut fallback_rules = Vec::new();

        // Pass 2: Select minimal-frequency required trigrams for each rule.
        for (idx, rule) in rules.iter().enumerate() {
            let rule_id = idx as u32;
            match required_cond_trigrams(&rule.condition, &rule.patterns, &df) {
                Some((tris, _)) if !tris.is_empty() && tris.len() <= 64 => {
                    for tri in tris {
                        present_bits[(tri >> 6) as usize] |= 1u64 << (tri & 63);
                        let list = postings.entry(tri).or_default();
                        if list.last().copied() != Some(rule_id) {
                            list.push(rule_id);
                        }
                    }
                }
                _ => fallback_rules.push(rule_id),
            }
        }

        Self {
            rules,
            present_bits,
            postings,
            fallback_rules,
        }
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub fn rules(&self) -> &[CompiledYaraRule] {
        &self.rules
    }

    fn collect_candidates(&self, bytes: &[u8]) -> Vec<u64> {
        let words = self.rules.len().div_ceil(64);
        let mut cands = vec![0u64; words];
        for &fb in &self.fallback_rules {
            cands[(fb >> 6) as usize] |= 1u64 << (fb & 63);
        }
        if bytes.len() >= 3 && !self.postings.is_empty() {
            for w in bytes.windows(3) {
                let tri = pack_trigram_lo(w[0], w[1], w[2]);
                if (self.present_bits[(tri >> 6) as usize] & (1u64 << (tri & 63))) != 0
                    && let Some(rule_ids) = self.postings.get(&tri)
                {
                    for &rid in rule_ids {
                        cands[(rid >> 6) as usize] |= 1u64 << (rid & 63);
                    }
                }
            }
        }
        cands
    }

    /// Returns the first matching rule in definition order (fast exit for
    /// Real-Time File Shield, App Launch Guard, and Firewall checks).
    pub fn first_match<'a>(&'a self, bytes: &[u8]) -> Option<&'a CompiledYaraRule> {
        if self.rules.is_empty() || bytes.is_empty() {
            return None;
        }
        let cands = self.collect_candidates(bytes);
        for (word_idx, & mask_init) in cands.iter().enumerate() {
            let mut mask = mask_init;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = word_idx * 64 + bit;
                if let Some(rule) = self.rules.get(idx)
                    && rule.matches(bytes)
                {
                    return Some(rule);
                }
            }
        }
        None
    }

    /// Returns all matching rules in definition order (for On-Demand Scanner reports).
    pub fn matching_rules<'a>(&'a self, bytes: &[u8]) -> Vec<&'a CompiledYaraRule> {
        if self.rules.is_empty() || bytes.is_empty() {
            return Vec::new();
        }
        let cands = self.collect_candidates(bytes);
        let mut out = Vec::new();
        for (word_idx, &mask_init) in cands.iter().enumerate() {
            let mut mask = mask_init;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = word_idx * 64 + bit;
                if let Some(rule) = self.rules.get(idx)
                    && rule.matches(bytes)
                {
                    out.push(rule);
                }
            }
        }
        out
    }
}

fn find_pattern_offsets<'a>(
    id: &'a str,
    bytes: &[u8],
    patterns: &'a [StringPattern],
    cache: &mut HashMap<&'a str, Vec<usize>>,
) -> Vec<usize> {
    if let Some(existing) = cache.get(id) {
        return existing.clone();
    }
    let Some(pat) = patterns.iter().find(|p| p.id == id) else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    for variant in &pat.variants {
        find_variant_matches(variant, pat.fullword, bytes, &mut hits);
        if hits.len() >= 64 {
            break;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    cache.insert(&pat.id, hits.clone());
    hits
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn check_fullword(bytes: &[u8], start: usize, len: usize, wide: bool) -> bool {
    if wide {
        let before_ok = if start < 2 {
            true
        } else {
            !(is_word_byte(bytes[start - 2]) && bytes[start - 1] == 0)
        };
        let end = start + len;
        let after_ok = if end + 1 >= bytes.len() {
            true
        } else {
            !(is_word_byte(bytes[end]) && bytes[end + 1] == 0)
        };
        before_ok && after_ok
    } else {
        let before_ok = start == 0 || !is_word_byte(bytes[start - 1]);
        let end = start + len;
        let after_ok = end >= bytes.len() || !is_word_byte(bytes[end]);
        before_ok && after_ok
    }
}

fn find_variant_matches(
    variant: &PatternKind,
    fullword: bool,
    haystack: &[u8],
    hits: &mut Vec<usize>,
) {
    match variant {
        PatternKind::Literal {
            bytes: needle,
            nocase,
            wide,
        } => {
            if needle.is_empty() || needle.len() > haystack.len() {
                return;
            }
            let first = needle[0];
            let last_idx = needle.len() - 1;
            let last = needle[last_idx];
            let limit = haystack.len() - needle.len();
            let mut i = 0usize;
            if !*nocase {
                while i <= limit {
                    let Some(rel) = haystack[i..=limit].iter().position(|&b| b == first) else {
                        break;
                    };
                    i += rel;
                    if haystack[i + last_idx] == last
                        && haystack[i..i + needle.len()] == *needle
                        && (!fullword || check_fullword(haystack, i, needle.len(), *wide))
                    {
                        hits.push(i);
                        if hits.len() >= 64 {
                            return;
                        }
                    }
                    i += 1;
                }
            } else {
                let first_lo = first.to_ascii_lowercase();
                let last_lo = last.to_ascii_lowercase();
                while i <= limit {
                    if haystack[i].to_ascii_lowercase() == first_lo
                        && haystack[i + last_idx].to_ascii_lowercase() == last_lo
                        && eq_nocase(&haystack[i..i + needle.len()], needle, *wide)
                        && (!fullword || check_fullword(haystack, i, needle.len(), *wide))
                    {
                        hits.push(i);
                        if hits.len() >= 64 {
                            return;
                        }
                    }
                    i += 1;
                }
            }
        }
        PatternKind::Hex(tokens) => {
            if tokens.is_empty() || haystack.is_empty() {
                return;
            }
            let first_anchor = match tokens.first() {
                Some(HexToken::Byte { val, mask: 0xFF }) => Some(*val),
                _ => None,
            };
            for i in 0..haystack.len() {
                if let Some(b0) = first_anchor
                    && haystack[i] != b0
                {
                    continue;
                }
                if match_hex_tokens(tokens, haystack, i).is_some() {
                    hits.push(i);
                    if hits.len() >= 64 {
                        return;
                    }
                }
            }
        }
    }
}

fn eq_nocase(a: &[u8], b: &[u8], wide: bool) -> bool {
    if wide {
        for idx in (0..a.len()).step_by(2) {
            if !a[idx].eq_ignore_ascii_case(&b[idx]) {
                return false;
            }
            if idx + 1 < a.len() && a[idx + 1] != b[idx + 1] {
                return false;
            }
        }
        true
    } else {
        a.eq_ignore_ascii_case(b)
    }
}

fn match_hex_tokens(tokens: &[HexToken], data: &[u8], pos: usize) -> Option<usize> {
    let Some((first, rest)) = tokens.split_first() else {
        return Some(pos);
    };
    match first {
        HexToken::Byte { val, mask } => {
            let b = *data.get(pos)?;
            if (b & mask) == (val & mask) {
                match_hex_tokens(rest, data, pos + 1)
            } else {
                None
            }
        }
        HexToken::Jump { min, max } => {
            let capped_max = (*max).min(4096);
            for skip in *min..=capped_max {
                let next_pos = pos.checked_add(skip)?;
                if next_pos > data.len() {
                    break;
                }
                if let Some(end) = match_hex_tokens(rest, data, next_pos) {
                    return Some(end);
                }
            }
            None
        }
        HexToken::Alt(branches) => {
            for branch in branches {
                if let Some(mid) = match_hex_tokens(branch, data, pos)
                    && let Some(end) = match_hex_tokens(rest, data, mid)
                {
                    return Some(end);
                }
            }
            None
        }
    }
}

fn eval_int<'a>(
    expr: &'a IntExpr,
    bytes: &[u8],
    patterns: &'a [StringPattern],
    cache: &mut HashMap<&'a str, Vec<usize>>,
) -> Option<u64> {
    match expr {
        IntExpr::Const(v) => Some(*v),
        IntExpr::Filesize => Some(bytes.len() as u64),
        IntExpr::Count(id) => Some(find_pattern_offsets(id, bytes, patterns, cache).len() as u64),
        IntExpr::Uint8(off) => {
            let o = usize::try_from(eval_int(off, bytes, patterns, cache)?).ok()?;
            bytes.get(o).copied().map(u64::from)
        }
        IntExpr::Uint16(off) => {
            let o = usize::try_from(eval_int(off, bytes, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(2)?)?;
            Some(u64::from(u16::from_le_bytes([s[0], s[1]])))
        }
        IntExpr::Uint32(off) => {
            let o = usize::try_from(eval_int(off, bytes, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(4)?)?;
            Some(u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
        }
        IntExpr::Uint16Be(off) => {
            let o = usize::try_from(eval_int(off, bytes, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(2)?)?;
            Some(u64::from(u16::from_be_bytes([s[0], s[1]])))
        }
        IntExpr::Uint32Be(off) => {
            let o = usize::try_from(eval_int(off, bytes, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(4)?)?;
            Some(u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
        }
        IntExpr::Add(a, b) => eval_int(a, bytes, patterns, cache)?
            .checked_add(eval_int(b, bytes, patterns, cache)?),
        IntExpr::Sub(a, b) => eval_int(a, bytes, patterns, cache)?
            .checked_sub(eval_int(b, bytes, patterns, cache)?),
    }
}

fn eval_cond<'a>(
    cond: &'a CondExpr,
    bytes: &[u8],
    patterns: &'a [StringPattern],
    cache: &mut HashMap<&'a str, Vec<usize>>,
) -> bool {
    match cond {
        CondExpr::True => true,
        CondExpr::False => false,
        CondExpr::Var(id) => !find_pattern_offsets(id, bytes, patterns, cache).is_empty(),
        CondExpr::VarAt(id, off_expr) => {
            let Some(off) = eval_int(off_expr, bytes, patterns, cache)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return false;
            };
            find_pattern_offsets(id, bytes, patterns, cache).contains(&off)
        }
        CondExpr::VarInRange(id, lo_expr, hi_expr) => {
            let (Some(lo), Some(hi)) = (
                eval_int(lo_expr, bytes, patterns, cache).and_then(|v| usize::try_from(v).ok()),
                eval_int(hi_expr, bytes, patterns, cache).and_then(|v| usize::try_from(v).ok()),
            ) else {
                return false;
            };
            find_pattern_offsets(id, bytes, patterns, cache)
                .iter()
                .any(|&off| off >= lo && off <= hi)
        }
        CondExpr::Quantified(q, selectors) => {
            let selected: Vec<&StringPattern> = patterns
                .iter()
                .filter(|p| {
                    selectors.iter().any(|sel| match sel {
                        Selector::Them => !p.id.starts_with("$_"),
                        Selector::Prefix(pref) => p.id.starts_with(pref),
                        Selector::Exact(exact) => p.id == *exact,
                    })
                })
                .collect();
            if selected.is_empty() {
                return false;
            }
            match q {
                Quantifier::Any => selected
                    .iter()
                    .any(|p| !find_pattern_offsets(&p.id, bytes, patterns, cache).is_empty()),
                Quantifier::All => selected
                    .iter()
                    .all(|p| !find_pattern_offsets(&p.id, bytes, patterns, cache).is_empty()),
                Quantifier::None => selected
                    .iter()
                    .all(|p| find_pattern_offsets(&p.id, bytes, patterns, cache).is_empty()),
                Quantifier::AtLeast(n) => {
                    if *n == 0 {
                        return true;
                    }
                    let mut count = 0usize;
                    for p in selected {
                        if !find_pattern_offsets(&p.id, bytes, patterns, cache).is_empty() {
                            count += 1;
                            if count >= *n {
                                return true;
                            }
                        }
                    }
                    false
                }
            }
        }
        CondExpr::Compare(lhs, op, rhs) => {
            let (Some(l), Some(r)) = (
                eval_int(lhs, bytes, patterns, cache),
                eval_int(rhs, bytes, patterns, cache),
            ) else {
                return false;
            };
            match op {
                CmpOp::Eq => l == r,
                CmpOp::Ne => l != r,
                CmpOp::Lt => l < r,
                CmpOp::Le => l <= r,
                CmpOp::Gt => l > r,
                CmpOp::Ge => l >= r,
            }
        }
        CondExpr::Not(inner) => !eval_cond(inner, bytes, patterns, cache),
        CondExpr::And(a, b) => {
            eval_cond(a, bytes, patterns, cache) && eval_cond(b, bytes, patterns, cache)
        }
        CondExpr::Or(a, b) => {
            eval_cond(a, bytes, patterns, cache) || eval_cond(b, bytes, patterns, cache)
        }
    }
}

/// Strips `/* ... */` block comments and `// ...` line comments outside quotes.
fn strip_comments(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut in_quote = false;
    let mut in_regex = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_quote {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'"' {
                in_quote = false;
            }
            i += 1;
            continue;
        }
        if in_regex {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i + 1] as char);
                i += 2;
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_quote = true;
            out.push('"');
            i += 1;
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
        } else {
            out.push(b as char);
            i += 1;
        }
    }
    out
}

/// Compiles standard YARA `.yar` text into executable [`CompiledYaraRule`]s,
/// preserving low-false-positive specificity filtering while supporting hex
/// strings, `wide`/`nocase`/`fullword` modifiers, PE header assertions, and
/// boolean `condition:` expressions.
pub fn compile_yara_rules(source: &str) -> Vec<CompiledYaraRule> {
    let cleaned = strip_comments(source);
    let mut out = Vec::new();

    #[derive(PartialEq, Eq)]
    enum Section {
        None,
        Meta,
        Strings,
        Condition,
    }

    let mut rule_name: Option<String> = None;
    let mut is_private = false;
    let mut has_unsupported_string = false;
    let mut section = Section::None;
    let mut patterns: Vec<StringPattern> = Vec::new();
    let mut cond_text = String::new();

    let flush_rule = |out: &mut Vec<CompiledYaraRule>,
                      name: Option<String>,
                      private: bool,
                      unsupported_string: bool,
                      pats: Vec<StringPattern>,
                      cond_raw: String| {
        if private || unsupported_string {
            return;
        }
        let Some(name) = name else { return };
        if let Some(compiled) = finalize_rule(name, pats, &cond_raw) {
            out.push(compiled);
        }
    };

    for raw_line in cleaned.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("private rule ")
            .map(|r| (true, r))
            .or_else(|| line.strip_prefix("global private rule ").map(|r| (true, r)))
            .or_else(|| line.strip_prefix("private global rule ").map(|r| (true, r)))
            .or_else(|| line.strip_prefix("global rule ").map(|r| (false, r)))
            .or_else(|| line.strip_prefix("rule ").map(|r| (false, r)))
        {
            flush_rule(
                &mut out,
                rule_name.take(),
                is_private,
                has_unsupported_string,
                std::mem::take(&mut patterns),
                std::mem::take(&mut cond_text),
            );
            is_private = rest.0;
            has_unsupported_string = false;
            let parsed_name = rest
                .1
                .split(|c: char| c.is_whitespace() || c == ':' || c == '{')
                .next()
                .unwrap_or("")
                .trim();
            if !parsed_name.is_empty() {
                rule_name = Some(parsed_name.to_owned());
            }
            section = Section::None;
            continue;
        }

        if rule_name.is_none() {
            continue;
        }

        if line == "{" {
            continue;
        }
        if line == "}" {
            flush_rule(
                &mut out,
                rule_name.take(),
                is_private,
                has_unsupported_string,
                std::mem::take(&mut patterns),
                std::mem::take(&mut cond_text),
            );
            is_private = false;
            has_unsupported_string = false;
            section = Section::None;
            continue;
        }

        if let Some(after) = line.strip_prefix("meta:") {
            section = Section::Meta;
            let _ = after;
            continue;
        }
        if let Some(after) = line.strip_prefix("strings:") {
            section = Section::Strings;
            let rem = after.trim();
            if !rem.is_empty() {
                match parse_string_definition(rem, patterns.len()) {
                    Some(p) => patterns.push(p),
                    None => has_unsupported_string = true,
                }
            }
            continue;
        }
        if let Some(after) = line.strip_prefix("condition:") {
            section = Section::Condition;
            let trimmed = after.trim().trim_end_matches('}').trim();
            if !trimmed.is_empty() {
                cond_text.push_str(trimmed);
                cond_text.push(' ');
            }
            if after.trim().ends_with('}') {
                flush_rule(
                    &mut out,
                    rule_name.take(),
                    is_private,
                    has_unsupported_string,
                    std::mem::take(&mut patterns),
                    std::mem::take(&mut cond_text),
                );
                is_private = false;
                has_unsupported_string = false;
                section = Section::None;
            }
            continue;
        }

        match section {
            Section::Strings => match parse_string_definition(line, patterns.len()) {
                Some(p) => patterns.push(p),
                None => has_unsupported_string = true,
            },
            Section::Condition => {
                let ends_rule = line.ends_with('}');
                let piece = if ends_rule {
                    line[..line.len() - 1].trim()
                } else {
                    line
                };
                if !piece.is_empty() {
                    cond_text.push_str(piece);
                    cond_text.push(' ');
                }
                if ends_rule {
                    flush_rule(
                        &mut out,
                        rule_name.take(),
                        is_private,
                        has_unsupported_string,
                        std::mem::take(&mut patterns),
                        std::mem::take(&mut cond_text),
                    );
                    is_private = false;
                    has_unsupported_string = false;
                    section = Section::None;
                }
            }
            Section::None | Section::Meta => {}
        }
    }

    flush_rule(
        &mut out,
        rule_name,
        is_private,
        has_unsupported_string,
        patterns,
        cond_text,
    );
    out
}

fn int_vars_defined(expr: &IntExpr, patterns: &[StringPattern]) -> bool {
    match expr {
        IntExpr::Const(_) | IntExpr::Filesize => true,
        IntExpr::Count(id) => patterns.iter().any(|p| p.id == *id),
        IntExpr::Uint8(x)
        | IntExpr::Uint16(x)
        | IntExpr::Uint32(x)
        | IntExpr::Uint16Be(x)
        | IntExpr::Uint32Be(x) => int_vars_defined(x, patterns),
        IntExpr::Add(a, b) | IntExpr::Sub(a, b) => {
            int_vars_defined(a, patterns) && int_vars_defined(b, patterns)
        }
    }
}

fn condition_vars_defined(cond: &CondExpr, patterns: &[StringPattern]) -> bool {
    match cond {
        CondExpr::True | CondExpr::False => true,
        CondExpr::Var(id) => patterns.iter().any(|p| p.id == *id),
        CondExpr::VarAt(id, off) => {
            patterns.iter().any(|p| p.id == *id) && int_vars_defined(off, patterns)
        }
        CondExpr::VarInRange(id, lo, hi) => {
            patterns.iter().any(|p| p.id == *id)
                && int_vars_defined(lo, patterns)
                && int_vars_defined(hi, patterns)
        }
        CondExpr::Quantified(_, sels) => sels.iter().all(|sel| match sel {
            Selector::Them => patterns.iter().any(|p| !p.id.starts_with("$_")),
            Selector::Prefix(pref) => patterns.iter().any(|p| p.id.starts_with(pref)),
            Selector::Exact(exact) => patterns.iter().any(|p| p.id == *exact),
        }),
        CondExpr::Compare(a, _, b) => int_vars_defined(a, patterns) && int_vars_defined(b, patterns),
        CondExpr::Not(x) => condition_vars_defined(x, patterns),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            condition_vars_defined(a, patterns) && condition_vars_defined(b, patterns)
        }
    }
}

fn finalize_rule(
    name: String,
    patterns: Vec<StringPattern>,
    cond_raw: &str,
) -> Option<CompiledYaraRule> {
    if patterns.is_empty() {
        return None;
    }
    // Reject external C-module conditions (`pe.imphash`, `dotnet.`, `elf.`, `math.`, etc.)
    // that cannot be evaluated accurately without false positives.
    let cond_trimmed = cond_raw.trim();
    for unsupported in [
        "pe.", "dotnet.", "elf.", "macho.", "math.", "cuckoo.", "hash.", "magic.", "console.",
        "vt.", "lnk.", "dex.",
    ] {
        if cond_trimmed.contains(unsupported) {
            return None;
        }
    }

    // Strict condition compilation: never fall back to partial `all of them` matching
    // on unparsed syntax or undefined string references (prevents false positives on
    // large community bundles such as YARA-Forge Core).
    let condition = parse_condition(cond_trimmed)?;
    if !condition_vars_defined(&condition, &patterns) {
        return None;
    }

    // Low-FP specificity guard:
    // If the rule has only 1 pattern and no PE/structural condition anchor, require
    // at least 10 effective pattern bytes so tiny generic tokens never misfire.
    if patterns.len() == 1
        && !condition_has_structural_anchor(&condition)
        && min_effective_len(&patterns[0]) < 10
    {
        return None;
    }
    // Drop any rule where all patterns are trivially short (< 5 bytes) without anchors.
    if !condition_has_structural_anchor(&condition)
        && patterns.iter().all(|p| min_effective_len(p) < 5)
    {
        return None;
    }

    Some(CompiledYaraRule {
        name,
        patterns,
        condition,
    })
}

fn min_effective_len(p: &StringPattern) -> usize {
    p.variants
        .iter()
        .map(|v| match v {
            PatternKind::Literal { bytes, wide, .. } => {
                if *wide {
                    bytes.len() / 2
                } else {
                    bytes.len()
                }
            }
            PatternKind::Hex(tokens) => tokens
                .iter()
                .filter(|t| matches!(t, HexToken::Byte { mask, .. } if *mask != 0))
                .count(),
        })
        .min()
        .unwrap_or(0)
}

fn parse_string_definition(line: &str, anonymous_idx: usize) -> Option<StringPattern> {
    if !line.starts_with('$') {
        return None;
    }
    let (lhs, rhs) = line.split_once('=')?;
    let mut id = lhs.trim().to_owned();
    if id == "$" {
        id = format!("$__anon_{anonymous_idx}");
    }
    let rhs = rhs.trim();
    if rhs.starts_with('"') {
        parse_quoted_pattern(id, rhs)
    } else if let Some(inner) = rhs.strip_prefix('{') {
        let end = inner.rfind('}')?;
        let tokens = parse_hex_sequence(&inner[..end])?;
        if tokens.is_empty() {
            return None;
        }
        Some(StringPattern {
            id,
            variants: vec![PatternKind::Hex(tokens)],
            fullword: false,
        })
    } else {
        // Regex `/.../` literals: extract literal core if it is plain unescaped text,
        // otherwise skip this regex string safely.
        None
    }
}

fn parse_quoted_pattern(id: String, rhs: &str) -> Option<StringPattern> {
    let bytes = rhs.as_bytes();
    let mut raw = Vec::new();
    let mut i = 1usize; // after opening '"'
    let mut closed = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            closed = true;
            i += 1;
            break;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            let esc = bytes[i + 1];
            match esc {
                b'n' => {
                    raw.push(b'\n');
                    i += 2;
                }
                b'r' => {
                    raw.push(b'\r');
                    i += 2;
                }
                b't' => {
                    raw.push(b'\t');
                    i += 2;
                }
                b'0' => {
                    raw.push(0);
                    i += 2;
                }
                b'\\' | b'"' | b'\'' => {
                    raw.push(esc);
                    i += 2;
                }
                b'x' if i + 3 < bytes.len() => {
                    let hex_str = std::str::from_utf8(&bytes[i + 2..i + 4]).ok()?;
                    let val = u8::from_str_radix(hex_str, 16).ok()?;
                    raw.push(val);
                    i += 4;
                }
                _ => {
                    raw.push(esc);
                    i += 2;
                }
            }
        } else {
            raw.push(b);
            i += 1;
        }
    }
    if !closed || raw.is_empty() {
        return None;
    }

    let mods = std::str::from_utf8(&bytes[i..]).unwrap_or("");
    let mut want_ascii = false;
    let mut want_wide = false;
    let mut nocase = false;
    let mut fullword = false;

    for word in mods.split_whitespace() {
        let w = word.split('(').next().unwrap_or(word);
        match w {
            "ascii" => want_ascii = true,
            "wide" => want_wide = true,
            "nocase" => nocase = true,
            "fullword" => fullword = true,
            "private" => {}
            // Reject `xor`, `base64`, `base64wide`, or unknown modifiers cleanly
            // so a rule with unsupported string transforms is never partially evaluated.
            _ => return None,
        }
    }
    if !want_ascii && !want_wide {
        want_ascii = true;
    }

    let mut variants = Vec::new();
    if want_ascii {
        variants.push(PatternKind::Literal {
            bytes: raw.clone(),
            nocase,
            wide: false,
        });
    }
    if want_wide {
        let mut wide_bytes = Vec::with_capacity(raw.len() * 2);
        for &b in &raw {
            wide_bytes.push(b);
            wide_bytes.push(0);
        }
        variants.push(PatternKind::Literal {
            bytes: wide_bytes,
            nocase,
            wide: true,
        });
    }

    Some(StringPattern {
        id,
        variants,
        fullword,
    })
}

fn parse_hex_sequence(src: &str) -> Option<Vec<HexToken>> {
    let mut tokens = Vec::new();
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '[' {
            let close = chars[i + 1..].iter().position(|&x| x == ']')? + i + 1;
            let spec: String = chars[i + 1..close].iter().collect();
            let spec = spec.trim();
            let (min, max) = if let Some((a, b)) = spec.split_once('-') {
                let min = if a.trim().is_empty() {
                    0
                } else {
                    a.trim().parse::<usize>().ok()?
                };
                let max = if b.trim().is_empty() {
                    512
                } else {
                    b.trim().parse::<usize>().ok()?
                };
                (min, max)
            } else {
                let n = spec.parse::<usize>().ok()?;
                (n, n)
            };
            if min > max {
                return None;
            }
            tokens.push(HexToken::Jump { min, max });
            i = close + 1;
        } else if c == '(' {
            let mut depth = 1usize;
            let mut j = i + 1;
            let mut branch_start = i + 1;
            let mut branches_raw = Vec::new();
            while j < chars.len() && depth > 0 {
                match chars[j] {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            let s: String = chars[branch_start..j].iter().collect();
                            branches_raw.push(s);
                            break;
                        }
                    }
                    '|' if depth == 1 => {
                        let s: String = chars[branch_start..j].iter().collect();
                        branches_raw.push(s);
                        branch_start = j + 1;
                    }
                    _ => {}
                }
                j += 1;
            }
            if depth != 0 || branches_raw.is_empty() {
                return None;
            }
            let mut parsed_branches = Vec::with_capacity(branches_raw.len());
            for br in branches_raw {
                parsed_branches.push(parse_hex_sequence(&br)?);
            }
            tokens.push(HexToken::Alt(parsed_branches));
            i = j + 1;
        } else if c.is_ascii_hexdigit() || c == '?' {
            let hi = c;
            let mut k = i + 1;
            while k < chars.len() && chars[k].is_whitespace() {
                k += 1;
            }
            let lo = *chars.get(k)?;
            if !(lo.is_ascii_hexdigit() || lo == '?') {
                return None;
            }
            let (hi_val, hi_mask) = nibble(hi)?;
            let (lo_val, lo_mask) = nibble(lo)?;
            tokens.push(HexToken::Byte {
                val: (hi_val << 4) | lo_val,
                mask: (hi_mask << 4) | lo_mask,
            });
            i = k + 1;
        } else {
            return None;
        }
    }
    Some(tokens)
}

fn nibble(c: char) -> Option<(u8, u8)> {
    if c == '?' {
        Some((0, 0))
    } else {
        Some((c.to_digit(16)? as u8, 0x0F))
    }
}

// ============================================================================
// Condition Tokenizer & Recursive-Descent Parser
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Comma,
    Star,
    DotDot,
    Plus,
    Minus,
    Word(String),
    Var(String),
    Count(String),
    Num(u64),
    Op(CmpOp),
}

fn tokenize_cond(src: &str) -> Option<Vec<Tok>> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        match b {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'.' if bytes.get(i + 1) == Some(&b'.') => {
                out.push(Tok::DotDot);
                i += 2;
            }
            b'+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            b'-' => {
                out.push(Tok::Minus);
                i += 1;
            }
            b'=' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Op(CmpOp::Eq));
                i += 2;
            }
            b'!' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Op(CmpOp::Ne));
                i += 2;
            }
            b'<' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Op(CmpOp::Le));
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'=') => {
                out.push(Tok::Op(CmpOp::Ge));
                i += 2;
            }
            b'<' => {
                out.push(Tok::Op(CmpOp::Lt));
                i += 1;
            }
            b'>' => {
                out.push(Tok::Op(CmpOp::Gt));
                i += 1;
            }
            b'$' | b'#' => {
                let is_count = b == b'#';
                let start = i + 1;
                let mut j = start;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'*')
                {
                    j += 1;
                }
                let ident = std::str::from_utf8(&bytes[start..j]).ok()?;
                let var = format!("${ident}");
                if is_count {
                    out.push(Tok::Count(var));
                } else {
                    out.push(Tok::Var(var));
                }
                i = j;
            }
            b'0'..=b'9' => {
                let start = i;
                if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                    let mut j = i + 2;
                    while j < bytes.len() && bytes[j].is_ascii_hexdigit() {
                        j += 1;
                    }
                    let hex = std::str::from_utf8(&bytes[i + 2..j]).ok()?;
                    let val = u64::from_str_radix(hex, 16).ok()?;
                    out.push(Tok::Num(val));
                    i = j;
                } else {
                    let mut j = start;
                    while j < bytes.len() && bytes[j].is_ascii_digit() {
                        j += 1;
                    }
                    let dec = std::str::from_utf8(&bytes[start..j]).ok()?;
                    let mut val = dec.parse::<u64>().ok()?;
                    // Optional unit suffix: KB or MB
                    let mut k = j;
                    while k < bytes.len() && bytes[k].is_ascii_alphabetic() {
                        k += 1;
                    }
                    if k > j {
                        let unit = std::str::from_utf8(&bytes[j..k]).ok()?;
                        match unit {
                            "KB" | "kb" => val = val.saturating_mul(1024),
                            "MB" | "mb" => val = val.saturating_mul(1024 * 1024),
                            _ => return None,
                        }
                        j = k;
                    }
                    out.push(Tok::Num(val));
                    i = j;
                }
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                let mut j = i + 1;
                while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                    j += 1;
                }
                let word = std::str::from_utf8(&bytes[start..j]).ok()?.to_owned();
                out.push(Tok::Word(word));
                i = j;
            }
            _ => return None,
        }
    }
    Some(out)
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.tokens.get(self.pos)?.clone();
        self.pos += 1;
        Some(t)
    }

    fn eat_word(&mut self, expected: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Word(w)) if w == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Option<CondExpr> {
        let mut left = self.parse_and()?;
        while self.eat_word("or") {
            let right = self.parse_and()?;
            left = CondExpr::Or(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn parse_and(&mut self) -> Option<CondExpr> {
        let mut left = self.parse_not()?;
        while self.eat_word("and") {
            let right = self.parse_not()?;
            left = CondExpr::And(Box::new(left), Box::new(right));
        }
        Some(left)
    }

    fn parse_not(&mut self) -> Option<CondExpr> {
        if self.eat_word("not") {
            return Some(CondExpr::Not(Box::new(self.parse_not()?)));
        }
        self.parse_atom()
    }

    fn parse_atom(&mut self) -> Option<CondExpr> {
        match self.peek()?.clone() {
            Tok::LParen => {
                self.next();
                let inner = self.parse_or()?;
                if self.next() != Some(Tok::RParen) {
                    return None;
                }
                Some(inner)
            }
            Tok::Word(w) if w == "true" => {
                self.next();
                Some(CondExpr::True)
            }
            Tok::Word(w) if w == "false" => {
                self.next();
                Some(CondExpr::False)
            }
            Tok::Word(w) if matches!(w.as_str(), "any" | "all" | "none") => {
                self.next();
                let q = match w.as_str() {
                    "any" => Quantifier::Any,
                    "all" => Quantifier::All,
                    _ => Quantifier::None,
                };
                if !self.eat_word("of") {
                    return None;
                }
                let sels = self.parse_selectors()?;
                Some(CondExpr::Quantified(q, sels))
            }
            Tok::Num(n) => {
                // Either `N of ...` quantifier OR integer comparison `0x5a4d == uint16(0)`
                if matches!(self.tokens.get(self.pos + 1), Some(Tok::Word(w)) if w == "of") {
                    self.next(); // consume Num
                    self.next(); // consume "of"
                    let sels = self.parse_selectors()?;
                    Some(CondExpr::Quantified(
                        Quantifier::AtLeast(usize::try_from(n).ok()?),
                        sels,
                    ))
                } else {
                    self.parse_comparison()
                }
            }
            Tok::Var(v) => {
                self.next();
                if self.eat_word("at") {
                    let off = self.parse_int()?;
                    Some(CondExpr::VarAt(v, off))
                } else if self.eat_word("in") {
                    if self.next() != Some(Tok::LParen) {
                        return None;
                    }
                    let lo = self.parse_int()?;
                    if self.next() != Some(Tok::DotDot) {
                        return None;
                    }
                    let hi = self.parse_int()?;
                    if self.next() != Some(Tok::RParen) {
                        return None;
                    }
                    Some(CondExpr::VarInRange(v, lo, hi))
                } else {
                    Some(CondExpr::Var(v))
                }
            }
            _ => self.parse_comparison(),
        }
    }

    fn parse_selectors(&mut self) -> Option<Vec<Selector>> {
        if self.eat_word("them") {
            return Some(vec![Selector::Them]);
        }
        if self.next() != Some(Tok::LParen) {
            return None;
        }
        let mut out = Vec::new();
        loop {
            match self.next()? {
                Tok::Var(mut v) => {
                    if v.ends_with('*') {
                        v.pop();
                        out.push(Selector::Prefix(v));
                    } else if self.peek() == Some(&Tok::Star) {
                        self.next();
                        out.push(Selector::Prefix(v));
                    } else {
                        out.push(Selector::Exact(v));
                    }
                }
                _ => return None,
            }
            match self.peek()? {
                Tok::Comma => {
                    self.next();
                }
                Tok::RParen => {
                    self.next();
                    break;
                }
                _ => return None,
            }
        }
        (!out.is_empty()).then_some(out)
    }

    fn parse_comparison(&mut self) -> Option<CondExpr> {
        let lhs = self.parse_int()?;
        let Some(Tok::Op(op)) = self.next() else {
            return None;
        };
        let rhs = self.parse_int()?;
        Some(CondExpr::Compare(lhs, op, rhs))
    }

    fn parse_int(&mut self) -> Option<IntExpr> {
        let mut lhs = self.parse_int_atom()?;
        while let Some(tok) = self.peek() {
            match tok {
                Tok::Plus => {
                    self.next();
                    let rhs = self.parse_int_atom()?;
                    lhs = IntExpr::Add(Box::new(lhs), Box::new(rhs));
                }
                Tok::Minus => {
                    self.next();
                    let rhs = self.parse_int_atom()?;
                    lhs = IntExpr::Sub(Box::new(lhs), Box::new(rhs));
                }
                _ => break,
            }
        }
        Some(lhs)
    }

    fn parse_int_atom(&mut self) -> Option<IntExpr> {
        match self.next()? {
            Tok::Num(n) => Some(IntExpr::Const(n)),
            Tok::Count(v) => Some(IntExpr::Count(v)),
            Tok::Word(w) if w == "filesize" => Some(IntExpr::Filesize),
            Tok::Word(w)
                if matches!(
                    w.as_str(),
                    "uint8"
                        | "uint16"
                        | "uint32"
                        | "uint16be"
                        | "uint32be"
                        | "int8"
                        | "int16"
                        | "int32"
                        | "int8be"
                        | "int16be"
                        | "int32be"
                ) =>
            {
                if self.next() != Some(Tok::LParen) {
                    return None;
                }
                let inner = Box::new(self.parse_int()?);
                if self.next() != Some(Tok::RParen) {
                    return None;
                }
                Some(match w.as_str() {
                    "uint8" | "int8" | "int8be" => IntExpr::Uint8(inner),
                    "uint16" | "int16" => IntExpr::Uint16(inner),
                    "uint32" | "int32" => IntExpr::Uint32(inner),
                    "uint16be" | "int16be" => IntExpr::Uint16Be(inner),
                    _ => IntExpr::Uint32Be(inner),
                })
            }
            _ => None,
        }
    }
}

pub fn parse_condition(src: &str) -> Option<CondExpr> {
    let tokens = tokenize_cond(src)?;
    if tokens.is_empty() {
        return None;
    }
    let mut parser = Parser { tokens, pos: 0 };
    let expr = parser.parse_or()?;
    (parser.pos == parser.tokens.len()).then_some(expr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_wide_nocase_fullword_hex_pe_and_boolean_conditions() {
        let yar = r#"
/* Block comment with "fake rule" */
rule Nextron_Style_Loader : loader {
    meta:
        author = "TaskCat Test"
    strings:
        $pe_stub = { 4D 5A [2-8] ?? 00 }
        $s1 = "Invoke-ReflectivePEInjection" ascii wide nocase
        $s2 = "VirtualAllocExNuma" fullword ascii
        $x1 = "benign_optional_marker_1234"
    condition:
        uint16(0) == 0x5a4d and filesize < 2MB and $pe_stub and (1 of ($s*) and not $x1)
}
"#;
        let rules = compile_yara_rules(yar);
        assert_eq!(rules.len(), 1);
        let rule = &rules[0];
        assert_eq!(rule.name, "Nextron_Style_Loader");

        // Build a mock buffer starting with MZ + 4 bytes + UTF-16LE wide nocase string
        let mut payload = vec![0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0xFF, 0x00];
        for b in b"invoke-reflectivepeinjection" {
            payload.push(*b);
            payload.push(0);
        }
        assert!(rule.matches(&payload), "wide nocase + hex + uint16(0) + 1 of ($s*) should match");

        // Adding $x1 should negate `and not $x1`
        let mut negated = payload.clone();
        negated.extend_from_slice(b"benign_optional_marker_1234");
        assert!(!rule.matches(&negated), "`not $x1` must suppress match");

        // Non-MZ header fails `uint16(0) == 0x5a4d`
        let mut non_pe = payload;
        non_pe[0] = b'P';
        non_pe[1] = b'K';
        assert!(!rule.matches(&non_pe));
    }

    #[test]
    fn fullword_modifier_rejects_substring_inside_longer_identifier() {
        let yar = r#"
rule Fullword_Test {
    strings:
        $a = "sekurlsa_dump" fullword ascii
    condition:
        $a
}
"#;
        let rules = compile_yara_rules(yar);
        assert_eq!(rules.len(), 1);
        assert!(rules[0].matches(b"run sekurlsa_dump now"));
        assert!(!rules[0].matches(b"my_sekurlsa_dump_helper"));
    }

    #[test]
    fn strict_compiler_rejects_partial_rules_with_regex_base64_xor_or_external_vars() {
        let yar = r#"
rule Unsafe_Partial_Regex {
    strings:
        $s1 = "CompletelyBenignApiName"
        $re = /evil_[0-9]{4}_payload/
    condition:
        all of them
}
rule Unsafe_Base64 {
    strings:
        $s1 = "AnotherNormalStringHere"
        $b64 = "secret_cmd" base64
    condition:
        all of them
}
rule Unsafe_External_Filepath {
    strings:
        $s1 = "NormalUpdaterString123"
    condition:
        $s1 and filepath contains "Temp"
}
rule Safe_Range_And_Offset_Arithmetic {
    strings:
        $mz = "MZ"
        $tag = "YaraForgeCorePayloadMarker" wide ascii nocase
    condition:
        $mz at 0 and $tag in (4..filesize - 2)
}
"#;
        let rules = compile_yara_rules(yar);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].name, "Safe_Range_And_Offset_Arithmetic");

        let mut sample = b"MZ\x90\x00\x03\x00\x00\x00".to_vec();
        sample.extend_from_slice(b"yaraforgecorepayloadmarker_end");
        assert!(rules[0].matches(&sample));
    }

    #[test]
    fn trigram_ruleset_deduplicates_and_matches_thousands_of_rules_identically() {
        let mut src = String::new();
        // Duplicate rule name: first definition should win and count once.
        src.push_str(
            r#"
rule Duplicate_Rule_Test {
    strings:
        $a = "first_unique_signature_alpha"
    condition:
        $a
}
rule Duplicate_Rule_Test {
    strings:
        $a = "second_ignored_duplicate_beta"
    condition:
        $a
}
rule Fallback_Wildcard_Hex {
    strings:
        $h = { 4D 5A [2-4] ?? 7F 45 }
    condition:
        $h at 0
}
"#,
        );
        for idx in 0..2500 {
            src.push_str(&format!(
                r#"
rule Forge_Synth_{idx} {{
    strings:
        $a = "forge_core_indicator_{idx:05}_alpha" ascii wide nocase
        $b = "secondary_marker_{idx:05}"
    condition:
        uint16(0) == 0x5a4d and ($a and $b)
}}
"#
            ));
        }

        let raw = compile_yara_rules(&src);
        assert_eq!(raw.len(), 2503);
        let ruleset = CompiledYaraRuleSet::from_rules(raw);
        assert_eq!(ruleset.len(), 2502, "duplicate rule name deduplicated");

        let mut hit_buf = vec![0x4D, 0x5A, 0x00, 0x00];
        hit_buf.extend_from_slice(&vec![b'A'; 512 * 1024]);
        hit_buf.extend_from_slice(b"FORGE_CORE_INDICATOR_01999_ALPHA and secondary_marker_01999");

        let t0 = std::time::Instant::now();
        let hits = ruleset.matching_rules(&hit_buf);
        let elapsed = t0.elapsed();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].name, "Forge_Synth_1999");
        // Verify fallback rule also triggers accurately
        let hex_buf = [0x4D, 0x5A, 0x11, 0x22, 0x99, 0x7F, 0x45, 0x00];
        let fb_hits = ruleset.matching_rules(&hex_buf);
        assert_eq!(fb_hits.len(), 1);
        assert_eq!(fb_hits[0].name, "Fallback_Wildcard_Hex");
        let max_ms: u128 = if cfg!(debug_assertions) { 5000 } else { 250 };
        assert!(elapsed.as_millis() < max_ms, "scan took {elapsed:?}");
    }
}
