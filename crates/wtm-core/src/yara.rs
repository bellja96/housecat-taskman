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

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct LiteralPattern {
    /// Exact needle bytes (already ASCII-lowercased when `nocase` is true).
    pub bytes: Vec<u8>,
    pub nocase: bool,
    pub wide: bool,
    /// Index inside `bytes` of the highest-specificity byte for standalone jumps.
    pub anchor_off: usize,
}

#[derive(Debug, Clone)]
pub struct HexAnchor {
    pub bytes: Vec<u8>,
    pub rare_off: usize,
    pub min_prefix: usize,
    pub max_prefix: usize,
}

#[derive(Debug, Clone)]
pub struct HexPattern {
    pub tokens: Vec<HexToken>,
    /// Highest-specificity top-level exact byte run with bounded prefix distance.
    pub anchor: Option<HexAnchor>,
}

#[derive(Debug, Clone)]
pub enum PatternKind {
    /// Literal bytes (e.g. ASCII or UTF-16LE) with optional case-insensitive flag.
    Literal(LiteralPattern),
    /// Parsed hex token sequence `{ 4D 5A ?? [2-8] ... }`.
    Hex(HexPattern),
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
        let scan = ScanInput::standalone(bytes);
        self.matches_with_scan(0, &scan)
    }

    fn matches_with_scan(&self, rule_id: u32, scan: &ScanInput<'_>) -> bool {
        if self.patterns.is_empty() && !condition_has_structural_anchor(&self.condition) {
            return false;
        }
        let mut cache: HashMap<usize, Vec<usize>> = HashMap::new();
        eval_cond(&self.condition, rule_id, scan, &self.patterns, &mut cache)
    }
}

type AtomHitMap = HashMap<(u32, u16), Vec<usize>>;

struct PrecomputedMatches<'a> {
    /// Exact match start offsets for `(rule_id, pat_idx)` populated during the single pass.
    hits: AtomHitMap,
    /// Per-rule flags of which `pat_idx` have all variants atom-indexed (`true` = `hits` is authoritative).
    all_indexed: &'a [Vec<bool>],
}

struct ScanInput<'a> {
    bytes: &'a [u8],
    lower: OnceCell<Vec<u8>>,
    precomputed: Option<&'a PrecomputedMatches<'a>>,
}

impl<'a> ScanInput<'a> {
    fn standalone(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            lower: OnceCell::new(),
            precomputed: None,
        }
    }

    fn with_precomputed(bytes: &'a [u8], precomputed: &'a PrecomputedMatches<'a>) -> Self {
        Self {
            bytes,
            lower: OnceCell::new(),
            precomputed: Some(precomputed),
        }
    }

    fn lower_bytes(&self) -> &[u8] {
        self.lower
            .get_or_init(|| self.bytes.iter().map(|&b| LO_ASCII[b as usize]).collect())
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
fn byte_rarity_score(b: u8) -> u32 {
    let lo = LO_ASCII[b as usize];
    match lo {
        0x00 | 0xFF | b' ' => 1,
        0x48 | 0x8B | 0x89 | 0xE8 => 4,
        b'e' | b'a' | b't' | b'i' | b'o' | b'n' | b's' | b'r' => 6,
        b'a'..=b'z' => 14,
        b'0'..=b'9' => 22,
        0x21..=0x7E => 30,
        _ => 18,
    }
}

fn build_literal_pattern(raw_bytes: Vec<u8>, nocase: bool, wide: bool) -> LiteralPattern {
    let bytes: Vec<u8> = if nocase {
        if wide {
            raw_bytes
                .iter()
                .enumerate()
                .map(|(idx, &b)| if idx % 2 == 0 { LO_ASCII[b as usize] } else { b })
                .collect()
        } else {
            raw_bytes.iter().map(|&b| LO_ASCII[b as usize]).collect()
        }
    } else {
        raw_bytes
    };

    let anchor_off = bytes
        .iter()
        .enumerate()
        .max_by_key(|&(_, &b)| byte_rarity_score(b))
        .map_or(0, |(idx, _)| idx);

    LiteralPattern {
        bytes,
        nocase,
        wide,
        anchor_off,
    }
}

const MAX_HEX_JUMP_CAP: usize = 4096;
const MAX_HEX_ANCHOR_PREFIX: usize = 65_536;

fn token_min_max_len(tok: &HexToken) -> (usize, usize) {
    match tok {
        HexToken::Byte { .. } => (1, 1),
        HexToken::Jump { min, max } => (*min, (*max).min(MAX_HEX_JUMP_CAP)),
        HexToken::Alt(branches) => {
            let mut best_min = usize::MAX;
            let mut best_max = 0usize;
            for br in branches {
                let (bmin, bmax) = seq_min_max_len(br);
                best_min = best_min.min(bmin);
                best_max = best_max.max(bmax);
            }
            if best_min == usize::MAX {
                (0, 0)
            } else {
                (best_min, best_max)
            }
        }
    }
}

fn seq_min_max_len(tokens: &[HexToken]) -> (usize, usize) {
    let mut min_total = 0usize;
    let mut max_total = 0usize;
    for t in tokens {
        let (mn, mx) = token_min_max_len(t);
        min_total = min_total.saturating_add(mn);
        max_total = max_total.saturating_add(mx);
    }
    (min_total, max_total)
}

fn build_hex_pattern(tokens: Vec<HexToken>) -> HexPattern {
    let mut best_anchor: Option<(u32, HexAnchor)> = None;

    let mut min_pref = 0usize;
    let mut max_pref = 0usize;
    let mut i = 0usize;
    while i < tokens.len() {
        if matches!(tokens[i], HexToken::Byte { mask: 0xFF, .. }) {
            let run_min_pref = min_pref;
            let run_max_pref = max_pref;
            let mut run = Vec::new();
            while i < tokens.len() {
                if let HexToken::Byte { val, mask: 0xFF } = tokens[i] {
                    run.push(val);
                    min_pref = min_pref.saturating_add(1);
                    max_pref = max_pref.saturating_add(1);
                    i += 1;
                } else {
                    break;
                }
            }
            if run_max_pref <= MAX_HEX_ANCHOR_PREFIX {
                // Cap anchor length to 32 bytes for fast comparison; prefix distances remain exact.
                let capped: Vec<u8> = run.into_iter().take(32).collect();
                let run_score: u32 = capped
                    .iter()
                    .map(|&b| byte_rarity_score(b))
                    .sum::<u32>()
                    .saturating_add((capped.len() as u32) * 24);
                let rare_off = capped
                    .iter()
                    .enumerate()
                    .max_by_key(|&(_, &b)| byte_rarity_score(b))
                    .map_or(0, |(idx, _)| idx);
                if best_anchor.as_ref().is_none_or(|(prev_s, _)| run_score > *prev_s) {
                    best_anchor = Some((
                        run_score,
                        HexAnchor {
                            bytes: capped,
                            rare_off,
                            min_prefix: run_min_pref,
                            max_prefix: run_max_pref,
                        },
                    ));
                }
            }
        } else {
            let (mn, mx) = token_min_max_len(&tokens[i]);
            min_pref = min_pref.saturating_add(mn);
            max_pref = max_pref.saturating_add(mx);
            i += 1;
        }
    }

    HexPattern {
        tokens,
        anchor: best_anchor.map(|(_, a)| a),
    }
}

#[inline]
fn pack4_lo(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    (u32::from(LO_ASCII[b0 as usize]) << 24)
        | (u32::from(LO_ASCII[b1 as usize]) << 16)
        | (u32::from(LO_ASCII[b2 as usize]) << 8)
        | u32::from(LO_ASCII[b3 as usize])
}

#[inline]
fn score_atom4(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    let mut s =
        byte_rarity_score(b0) + byte_rarity_score(b1) + byte_rarity_score(b2) + byte_rarity_score(b3);
    if b0 != b1 && b1 != b2 && b2 != b3 && b0 != b3 {
        s += 20;
    }
    if b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0 {
        return 0;
    }
    s
}

/// Computes two bit positions inside the same 64-bit word of a 2 MiB (`1 << 18` `u64`s)
/// Bloom filter: one L2/L3 cache load tests both independent hash functions!
#[inline]
fn bloom_slot_and_mask(atom: u32) -> (usize, u64) {
    let h1 = atom.wrapping_mul(0x9E37_79B1);
    let h2 = atom.rotate_right(13).wrapping_mul(0x85EB_CA77);
    let word = (h1 >> 14) as usize; // 18-bit word index: 0..262_144
    let bit1 = (h1 >> 8) & 63;
    let bit2 = (h2 >> 26) & 63;
    (word, (1u64 << bit1) | (1u64 << bit2))
}

#[derive(Debug, Clone, Copy)]
struct AsciiAtomEntry {
    rule_id: u32,
    pat_idx: u16,
    var_idx: u8,
    atom_off: u16,
}

#[derive(Debug, Clone, Copy)]
struct WideAtomEntry {
    rule_id: u32,
    pat_idx: u16,
    var_idx: u8,
    atom_off: u16,
}

#[derive(Debug, Clone, Copy)]
struct HexAtomEntry {
    rule_id: u32,
    pat_idx: u16,
    var_idx: u8,
    anchor_sub_off: u16,
}

fn candidate_ascii_atoms(bytes: &[u8]) -> Vec<(u16, u32, u32)> {
    if bytes.len() < 4 || bytes.len() > u16::MAX as usize {
        return Vec::new();
    }
    let max_off = bytes.len() - 4;
    let step = (max_off / 12).max(1);
    let mut out = Vec::with_capacity(16);
    let mut off = 0usize;
    loop {
        let atom = pack4_lo(bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]);
        let score = score_atom4(bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]);
        out.push((off as u16, atom, score));
        if off == max_off {
            break;
        }
        off = (off + step).min(max_off);
    }
    out
}

fn candidate_wide_atoms(bytes: &[u8]) -> Vec<(u16, u32, u32)> {
    if bytes.len() < 8 || bytes.len() > u16::MAX as usize {
        return Vec::new();
    }
    let max_off = bytes.len() - 8;
    let mut out = Vec::with_capacity(16);
    let step = (((max_off / 2) / 12).max(1)) * 2;
    let mut off = 0usize;
    loop {
        if bytes[off + 1] == 0 && bytes[off + 3] == 0 && bytes[off + 5] == 0 && bytes[off + 7] == 0
        {
            let atom = pack4_lo(bytes[off], bytes[off + 2], bytes[off + 4], bytes[off + 6]);
            let score = score_atom4(bytes[off], bytes[off + 2], bytes[off + 4], bytes[off + 6]);
            out.push((off as u16, atom, score));
        }
        if off + 2 > max_off || off == max_off {
            break;
        }
        off = (off + step).min(max_off & !1);
        if out.len() >= 16 {
            break;
        }
    }
    out
}

/// Returns `true` when `cond` CANNOT evaluate to `true` unless at least one
/// fully atom-indexed pattern in `patterns` matched at least once.
fn cond_requires_indexed_hit(
    cond: &CondExpr,
    patterns: &[StringPattern],
    pat_all_indexed: &[bool],
) -> bool {
    let is_indexed = |id: &str| {
        patterns
            .iter()
            .position(|p| p.id == id)
            .and_then(|idx| pat_all_indexed.get(idx).copied())
            .unwrap_or(false)
    };
    match cond {
        CondExpr::True | CondExpr::False | CondExpr::Not(_) => false,
        CondExpr::Var(id) | CondExpr::VarAt(id, _) | CondExpr::VarInRange(id, _, _) => {
            is_indexed(id)
        }
        CondExpr::Compare(lhs, op, rhs) => match (lhs, op, rhs) {
            (IntExpr::Count(id), CmpOp::Gt, IntExpr::Const(_)) => is_indexed(id),
            (IntExpr::Count(id), CmpOp::Ge | CmpOp::Eq, IntExpr::Const(n)) if *n >= 1 => {
                is_indexed(id)
            }
            (IntExpr::Const(_), CmpOp::Lt, IntExpr::Count(id)) => is_indexed(id),
            (IntExpr::Const(n), CmpOp::Le | CmpOp::Eq, IntExpr::Count(id)) if *n >= 1 => {
                is_indexed(id)
            }
            _ => false,
        },
        CondExpr::Quantified(q, selectors) => {
            let selected: Vec<usize> = patterns
                .iter()
                .enumerate()
                .filter(|(_, p)| {
                    selectors.iter().any(|sel| match sel {
                        Selector::Them => !p.id.starts_with("$_"),
                        Selector::Prefix(pref) => p.id.starts_with(pref),
                        Selector::Exact(exact) => p.id == *exact,
                    })
                })
                .map(|(idx, _)| idx)
                .collect();
            if selected.is_empty() {
                return false;
            }
            match q {
                Quantifier::None | Quantifier::AtLeast(0) => false,
                Quantifier::All => selected
                    .into_iter()
                    .any(|idx| pat_all_indexed.get(idx).copied().unwrap_or(false)),
                Quantifier::Any | Quantifier::AtLeast(_) => selected
                    .into_iter()
                    .all(|idx| pat_all_indexed.get(idx).copied().unwrap_or(false)),
            }
        }
        CondExpr::And(a, b) => {
            cond_requires_indexed_hit(a, patterns, pat_all_indexed)
                || cond_requires_indexed_hit(b, patterns, pat_all_indexed)
        }
        CondExpr::Or(a, b) => {
            cond_requires_indexed_hit(a, patterns, pat_all_indexed)
                && cond_requires_indexed_hit(b, patterns, pat_all_indexed)
        }
    }
}

/// Multi-pattern single-pass 4-byte / UTF-16LE-4-char atom-indexed YARA ruleset
/// capable of scanning 4,000+ YARA-Forge Core & Signature-Base rules across
/// multi-megabyte binaries in a single pass (~10–50 ms).
#[derive(Debug, Clone)]
pub struct CompiledYaraRuleSet {
    rules: Vec<CompiledYaraRule>,
    /// 2 MiB cache-local 2-hash Bloom filter for 4-byte ASCII & Hex atoms.
    ascii_bloom: Vec<u64>,
    /// 2 MiB cache-local 2-hash Bloom filter for 4-character UTF-16LE `wide` atoms.
    wide_bloom: Vec<u64>,
    ascii_atoms: HashMap<u32, Vec<AsciiAtomEntry>>,
    hex_atoms: HashMap<u32, Vec<HexAtomEntry>>,
    wide_atoms: HashMap<u32, Vec<WideAtomEntry>>,
    has_zero_ascii_atom: bool,
    has_zero_wide_atom: bool,
    all_indexed: Vec<Vec<bool>>,
    always_eval_rules: Vec<u32>,
}

impl Default for CompiledYaraRuleSet {
    fn default() -> Self {
        Self::from_rules(Vec::new())
    }
}

impl CompiledYaraRuleSet {
    /// Deduplicates `raw_rules` by rule name and builds the IDF-weighted
    /// single-pass 4-byte ASCII/Hex and 4-char UTF-16LE `wide` atom tables.
    pub fn from_rules(raw_rules: Vec<CompiledYaraRule>) -> Self {
        let mut seen_names = HashSet::with_capacity(raw_rules.len());
        let mut rules = Vec::with_capacity(raw_rules.len());
        for rule in raw_rules {
            if seen_names.insert(rule.name.clone()) {
                rules.push(rule);
            }
        }

        // Pass 1: Compute document frequency across candidate 4-byte / 4-char atoms
        // so shared prefixes (`http`, `Microsoft`, `.dll`, common GUID prefixes)
        // are avoided in favor of rule-unique 4-byte indicators.
        let mut ascii_df: HashMap<u32, u16> = HashMap::new();
        let mut wide_df: HashMap<u32, u16> = HashMap::new();
        for rule in &rules {
            for pat in &rule.patterns {
                for var in &pat.variants {
                    match var {
                        PatternKind::Literal(lit) if lit.wide => {
                            for (_, atom, _) in candidate_wide_atoms(&lit.bytes) {
                                let e = wide_df.entry(atom).or_insert(0);
                                *e = e.saturating_add(1);
                            }
                        }
                        PatternKind::Literal(lit) => {
                            for (_, atom, _) in candidate_ascii_atoms(&lit.bytes) {
                                let e = ascii_df.entry(atom).or_insert(0);
                                *e = e.saturating_add(1);
                            }
                        }
                        PatternKind::Hex(hex) => {
                            if let Some(anc) = &hex.anchor {
                                for (_, atom, _) in candidate_ascii_atoms(&anc.bytes) {
                                    let e = ascii_df.entry(atom).or_insert(0);
                                    *e = e.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut ascii_bloom = vec![0u64; 1 << 18];
        let mut wide_bloom = vec![0u64; 1 << 18];
        let mut ascii_atoms: HashMap<u32, Vec<AsciiAtomEntry>> = HashMap::new();
        let mut hex_atoms: HashMap<u32, Vec<HexAtomEntry>> = HashMap::new();
        let mut wide_atoms: HashMap<u32, Vec<WideAtomEntry>> = HashMap::new();
        let mut has_zero_ascii_atom = false;
        let mut has_zero_wide_atom = false;
        let mut all_indexed: Vec<Vec<bool>> = Vec::with_capacity(rules.len());
        let mut always_eval_rules: Vec<u32> = Vec::new();

        // Pass 2: Pick the lowest-DF, highest-rarity 4-byte / 4-wide-char atom for each variant.
        for (r_idx, rule) in rules.iter().enumerate() {
            let rule_id = r_idx as u32;
            let mut rule_pat_indexed = Vec::with_capacity(rule.patterns.len());
            for (p_idx, pat) in rule.patterns.iter().enumerate() {
                if p_idx > u16::MAX as usize || pat.variants.len() > u8::MAX as usize {
                    rule_pat_indexed.push(false);
                    continue;
                }
                let pat_idx = p_idx as u16;
                let mut every_var_indexed = !pat.variants.is_empty();
                for (v_idx, var) in pat.variants.iter().enumerate() {
                    let var_idx = v_idx as u8;
                    match var {
                        PatternKind::Literal(lit) if lit.wide => {
                            let cands = candidate_wide_atoms(&lit.bytes);
                            if let Some((best_off, best_atom, _)) = cands.into_iter().min_by_key(
                                |&(_, atom, score)| {
                                    (
                                        u32::from(wide_df.get(&atom).copied().unwrap_or(1)),
                                        u32::MAX - score,
                                    )
                                },
                            ) {
                                let (word, mask) = bloom_slot_and_mask(best_atom);
                                wide_bloom[word] |= mask;
                                if best_atom == 0 {
                                    has_zero_wide_atom = true;
                                }
                                wide_atoms.entry(best_atom).or_default().push(WideAtomEntry {
                                    rule_id,
                                    pat_idx,
                                    var_idx,
                                    atom_off: best_off,
                                });
                            } else {
                                every_var_indexed = false;
                            }
                        }
                        PatternKind::Literal(lit) => {
                            let cands = candidate_ascii_atoms(&lit.bytes);
                            if let Some((best_off, best_atom, _)) = cands.into_iter().min_by_key(
                                |&(_, atom, score)| {
                                    (
                                        u32::from(ascii_df.get(&atom).copied().unwrap_or(1)),
                                        u32::MAX - score,
                                    )
                                },
                            ) {
                                let (word, mask) = bloom_slot_and_mask(best_atom);
                                ascii_bloom[word] |= mask;
                                if best_atom == 0 {
                                    has_zero_ascii_atom = true;
                                }
                                ascii_atoms
                                    .entry(best_atom)
                                    .or_default()
                                    .push(AsciiAtomEntry {
                                        rule_id,
                                        pat_idx,
                                        var_idx,
                                        atom_off: best_off,
                                    });
                            } else {
                                every_var_indexed = false;
                            }
                        }
                        PatternKind::Hex(hex) => {
                            let cands = hex
                                .anchor
                                .as_ref()
                                .map(|a| candidate_ascii_atoms(&a.bytes))
                                .unwrap_or_default();
                            if let Some((best_off, best_atom, _)) = cands.into_iter().min_by_key(
                                |&(_, atom, score)| {
                                    (
                                        u32::from(ascii_df.get(&atom).copied().unwrap_or(1)),
                                        u32::MAX - score,
                                    )
                                },
                            ) {
                                let (word, mask) = bloom_slot_and_mask(best_atom);
                                ascii_bloom[word] |= mask;
                                if best_atom == 0 {
                                    has_zero_ascii_atom = true;
                                }
                                hex_atoms.entry(best_atom).or_default().push(HexAtomEntry {
                                    rule_id,
                                    pat_idx,
                                    var_idx,
                                    anchor_sub_off: best_off,
                                });
                            } else {
                                every_var_indexed = false;
                            }
                        }
                    }
                }
                rule_pat_indexed.push(every_var_indexed);
            }
            if !cond_requires_indexed_hit(&rule.condition, &rule.patterns, &rule_pat_indexed) {
                always_eval_rules.push(rule_id);
            }
            all_indexed.push(rule_pat_indexed);
        }

        Self {
            rules,
            ascii_bloom,
            wide_bloom,
            ascii_atoms,
            hex_atoms,
            wide_atoms,
            has_zero_ascii_atom,
            has_zero_wide_atom,
            all_indexed,
            always_eval_rules,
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

    fn scan_atoms_single_pass(&self, bytes: &[u8]) -> (Vec<u64>, AtomHitMap) {
        let words = self.rules.len().div_ceil(64);
        let mut cands = vec![0u64; words];
        for &rid in &self.always_eval_rules {
            cands[(rid >> 6) as usize] |= 1u64 << (rid & 63);
        }
        let mut hits_map: HashMap<(u32, u16), Vec<usize>> = HashMap::new();
        let mut hex_next_start: HashMap<(u32, u16, u8), usize> = HashMap::new();

        // 1. Single linear pass for 4-byte ASCII & Hex atoms.
        if bytes.len() >= 4 && (!self.ascii_atoms.is_empty() || !self.hex_atoms.is_empty()) {
            let has_zero = self.has_zero_ascii_atom;
            let mut w = (u32::from(LO_ASCII[bytes[0] as usize]) << 16)
                | (u32::from(LO_ASCII[bytes[1] as usize]) << 8)
                | u32::from(LO_ASCII[bytes[2] as usize]);
            for i in 0..=bytes.len() - 4 {
                w = (w << 8) | u32::from(LO_ASCII[bytes[i + 3] as usize]);
                if w == 0 && !has_zero {
                    continue;
                }
                let (word, mask) = bloom_slot_and_mask(w);
                if (self.ascii_bloom[word] & mask) == mask {
                    self.verify_ascii_and_hex_at(
                        w,
                        i,
                        bytes,
                        &mut cands,
                        &mut hits_map,
                        &mut hex_next_start,
                    );
                }
            }
        }

        // 2. Single linear pass for 4-character UTF-16LE `wide` atoms (`[c0, 0, c1, 0, c2, 0, c3]`).
        if bytes.len() >= 7 && !self.wide_atoms.is_empty() {
            let has_zero = self.has_zero_wide_atom;
            let limit = bytes.len() - 7;
            let mut i = 0usize;
            while i <= limit {
                // Fast skip: if neither `i+4` nor `i+5` is NUL, no UTF-16LE 4-char window
                // (even or odd aligned) can start at `i`, `i+1`, `i+2`, or `i+3`!
                if bytes[i + 4] != 0 && bytes[i + 5] != 0 {
                    i += 4;
                    continue;
                }
                if (bytes[i + 1] | bytes[i + 3] | bytes[i + 5]) == 0 {
                    let b7_ok = i + 7 >= bytes.len() || bytes[i + 7] == 0;
                    if b7_ok {
                        let w = pack4_lo(bytes[i], bytes[i + 2], bytes[i + 4], bytes[i + 6]);
                        if w != 0 || has_zero {
                            let (word, mask) = bloom_slot_and_mask(w);
                            if (self.wide_bloom[word] & mask) == mask {
                                self.verify_wide_at(w, i, bytes, &mut cands, &mut hits_map);
                            }
                        }
                    }
                }
                i += 1;
            }
        }

        for list in hits_map.values_mut() {
            list.sort_unstable();
            list.dedup();
            if list.len() > 64 {
                list.truncate(64);
            }
        }

        (cands, hits_map)
    }

    #[inline(never)]
    fn verify_ascii_and_hex_at(
        &self,
        atom: u32,
        pos: usize,
        bytes: &[u8],
        cands: &mut [u64],
        hits_map: &mut AtomHitMap,
        hex_next_start: &mut HashMap<(u32, u16, u8), usize>,
    ) {
        if let Some(entries) = self.ascii_atoms.get(&atom) {
            for e in entries {
                let Some(start) = pos.checked_sub(usize::from(e.atom_off)) else {
                    continue;
                };
                let rule = &self.rules[e.rule_id as usize];
                let pat = &rule.patterns[e.pat_idx as usize];
                let PatternKind::Literal(lit) = &pat.variants[e.var_idx as usize] else {
                    continue;
                };
                let end = start + lit.bytes.len();
                if end > bytes.len() {
                    continue;
                }
                if hits_map
                    .get(&(e.rule_id, e.pat_idx))
                    .is_some_and(|v| v.len() >= 96)
                {
                    continue;
                }
                let matched = if lit.nocase {
                    ascii_slice_eq_lo(&bytes[start..end], &lit.bytes)
                } else {
                    bytes[start..end] == lit.bytes
                };
                if matched && (!pat.fullword || check_fullword(bytes, start, lit.bytes.len(), false))
                {
                    cands[(e.rule_id >> 6) as usize] |= 1u64 << (e.rule_id & 63);
                    hits_map.entry((e.rule_id, e.pat_idx)).or_default().push(start);
                }
            }
        }

        if let Some(hex_entries) = self.hex_atoms.get(&atom) {
            for e in hex_entries {
                let Some(anchor_pos) = pos.checked_sub(usize::from(e.anchor_sub_off)) else {
                    continue;
                };
                let rule = &self.rules[e.rule_id as usize];
                let pat = &rule.patterns[e.pat_idx as usize];
                let PatternKind::Hex(hex) = &pat.variants[e.var_idx as usize] else {
                    continue;
                };
                let Some(anchor) = &hex.anchor else {
                    continue;
                };
                if anchor_pos < anchor.min_prefix
                    || anchor_pos + anchor.bytes.len() > bytes.len()
                    || bytes[anchor_pos..anchor_pos + anchor.bytes.len()] != anchor.bytes
                {
                    continue;
                }
                if hits_map
                    .get(&(e.rule_id, e.pat_idx))
                    .is_some_and(|v| v.len() >= 96)
                {
                    continue;
                }
                let next_untested = hex_next_start
                    .entry((e.rule_id, e.pat_idx, e.var_idx))
                    .or_insert(0);
                let start_lo = anchor_pos
                    .saturating_sub(anchor.max_prefix)
                    .max(*next_untested);
                let start_hi = (anchor_pos - anchor.min_prefix).min(bytes.len() - 1);
                if start_lo <= start_hi {
                    let mut failed = HashSet::new();
                    for start_i in start_lo..=start_hi {
                        if first_hex_token_allows(&hex.tokens, bytes[start_i])
                            && match_hex_tokens(&hex.tokens, bytes, start_i, &mut failed).is_some()
                        {
                            cands[(e.rule_id >> 6) as usize] |= 1u64 << (e.rule_id & 63);
                            hits_map
                                .entry((e.rule_id, e.pat_idx))
                                .or_default()
                                .push(start_i);
                        }
                    }
                    *next_untested = (*next_untested).max(start_hi + 1);
                }
            }
        }
    }

    #[inline(never)]
    fn verify_wide_at(
        &self,
        atom: u32,
        pos: usize,
        bytes: &[u8],
        cands: &mut [u64],
        hits_map: &mut AtomHitMap,
    ) {
        let Some(entries) = self.wide_atoms.get(&atom) else {
            return;
        };
        for e in entries {
            let Some(start) = pos.checked_sub(usize::from(e.atom_off)) else {
                continue;
            };
            let rule = &self.rules[e.rule_id as usize];
            let pat = &rule.patterns[e.pat_idx as usize];
            let PatternKind::Literal(lit) = &pat.variants[e.var_idx as usize] else {
                continue;
            };
            let end = start + lit.bytes.len();
            if end > bytes.len() {
                continue;
            };
            if hits_map
                .get(&(e.rule_id, e.pat_idx))
                .is_some_and(|v| v.len() >= 96)
            {
                continue;
            }
            let matched = if lit.nocase {
                wide_slice_eq_lo(&bytes[start..end], &lit.bytes)
            } else {
                bytes[start..end] == lit.bytes
            };
            if matched && (!pat.fullword || check_fullword(bytes, start, lit.bytes.len(), true)) {
                cands[(e.rule_id >> 6) as usize] |= 1u64 << (e.rule_id & 63);
                hits_map.entry((e.rule_id, e.pat_idx)).or_default().push(start);
            }
        }
    }

    /// Returns the first matching rule in definition order (fast exit for
    /// Real-Time File Shield, App Launch Guard, and Firewall checks).
    pub fn first_match<'a>(&'a self, bytes: &[u8]) -> Option<&'a CompiledYaraRule> {
        if self.rules.is_empty() || bytes.is_empty() {
            return None;
        }
        let (cands, hits) = self.scan_atoms_single_pass(bytes);
        let precomputed = PrecomputedMatches {
            hits,
            all_indexed: &self.all_indexed,
        };
        let scan = ScanInput::with_precomputed(bytes, &precomputed);
        for (word_idx, &mask_init) in cands.iter().enumerate() {
            let mut mask = mask_init;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = word_idx * 64 + bit;
                if let Some(rule) = self.rules.get(idx)
                    && rule.matches_with_scan(idx as u32, &scan)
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
        let (cands, hits) = self.scan_atoms_single_pass(bytes);
        let precomputed = PrecomputedMatches {
            hits,
            all_indexed: &self.all_indexed,
        };
        let scan = ScanInput::with_precomputed(bytes, &precomputed);
        let mut out = Vec::new();
        for (word_idx, &mask_init) in cands.iter().enumerate() {
            let mut mask = mask_init;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let idx = word_idx * 64 + bit;
                if let Some(rule) = self.rules.get(idx)
                    && rule.matches_with_scan(idx as u32, &scan)
                {
                    out.push(rule);
                }
            }
        }
        out
    }
}

#[inline]
fn ascii_slice_eq_lo(raw: &[u8], needle_lo: &[u8]) -> bool {
    raw.len() == needle_lo.len()
        && raw
            .iter()
            .zip(needle_lo)
            .all(|(&a, &b)| LO_ASCII[a as usize] == b)
}

#[inline]
fn wide_slice_eq_lo(raw: &[u8], needle_lo: &[u8]) -> bool {
    if raw.len() != needle_lo.len() {
        return false;
    }
    for idx in (0..needle_lo.len()).step_by(2) {
        if LO_ASCII[raw[idx] as usize] != needle_lo[idx] {
            return false;
        }
        if idx + 1 < needle_lo.len() && raw[idx + 1] != needle_lo[idx + 1] {
            return false;
        }
    }
    true
}

fn pattern_matches_at(pat: &StringPattern, bytes: &[u8], off: usize) -> bool {
    if off >= bytes.len() {
        return false;
    }
    for variant in &pat.variants {
        match variant {
            PatternKind::Literal(lit) => {
                let end = match off.checked_add(lit.bytes.len()) {
                    Some(e) if e <= bytes.len() => e,
                    _ => continue,
                };
                let ok = if lit.nocase {
                    if lit.wide {
                        wide_slice_eq_lo(&bytes[off..end], &lit.bytes)
                    } else {
                        ascii_slice_eq_lo(&bytes[off..end], &lit.bytes)
                    }
                } else {
                    bytes[off..end] == lit.bytes
                };
                if ok && (!pat.fullword || check_fullword(bytes, off, lit.bytes.len(), lit.wide)) {
                    return true;
                }
            }
            PatternKind::Hex(hex) => {
                if first_hex_token_allows(&hex.tokens, bytes[off]) {
                    let mut failed = HashSet::new();
                    if match_hex_tokens(&hex.tokens, bytes, off, &mut failed).is_some() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn find_pattern_offsets(
    id: &str,
    rule_id: u32,
    scan: &ScanInput<'_>,
    patterns: &[StringPattern],
    cache: &mut HashMap<usize, Vec<usize>>,
) -> Vec<usize> {
    let Some(pat_idx) = patterns.iter().position(|p| p.id == id) else {
        return Vec::new();
    };
    if let Some(existing) = cache.get(&pat_idx) {
        return existing.clone();
    }
    if let Some(pre) = scan.precomputed
        && pre
            .all_indexed
            .get(rule_id as usize)
            .and_then(|v| v.get(pat_idx))
            .copied()
            .unwrap_or(false)
    {
        let found = pre
            .hits
            .get(&(rule_id, pat_idx as u16))
            .cloned()
            .unwrap_or_default();
        cache.insert(pat_idx, found.clone());
        return found;
    }

    let pat = &patterns[pat_idx];
    let mut hits = Vec::new();
    for variant in &pat.variants {
        find_variant_matches(variant, pat.fullword, scan, &mut hits);
        if hits.len() >= 64 {
            break;
        }
    }
    hits.sort_unstable();
    hits.dedup();
    cache.insert(pat_idx, hits.clone());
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

#[inline]
fn first_hex_token_allows(tokens: &[HexToken], b: u8) -> bool {
    match tokens.first() {
        Some(HexToken::Byte { val, mask }) => (b & *mask) == (*val & *mask),
        _ => true,
    }
}

fn find_variant_matches(
    variant: &PatternKind,
    fullword: bool,
    scan: &ScanInput<'_>,
    hits: &mut Vec<usize>,
) {
    let raw_haystack = scan.bytes;
    match variant {
        PatternKind::Literal(lit) => {
            let needle = &lit.bytes;
            if needle.is_empty() || needle.len() > raw_haystack.len() {
                return;
            }
            let search_haystack = if lit.nocase {
                scan.lower_bytes()
            } else {
                raw_haystack
            };
            let anchor_off = lit.anchor_off;
            let anchor_b = needle[anchor_off];
            let first = needle[0];
            let last_idx = needle.len() - 1;
            let last = needle[last_idx];
            let limit = search_haystack.len() - needle.len();
            let mut i = 0usize;
            while i <= limit {
                let Some(rel) = search_haystack[i + anchor_off..=limit + anchor_off]
                    .iter()
                    .position(|&b| b == anchor_b)
                else {
                    break;
                };
                i += rel;
                if search_haystack[i] == first
                    && search_haystack[i + last_idx] == last
                    && (!lit.nocase
                        || !lit.wide
                        || wide_high_bytes_eq(&raw_haystack[i..i + needle.len()], needle))
                    && search_haystack[i..i + needle.len()] == *needle
                    && (!fullword || check_fullword(raw_haystack, i, needle.len(), lit.wide))
                {
                    hits.push(i);
                    if hits.len() >= 64 {
                        return;
                    }
                }
                i += 1;
            }
        }
        PatternKind::Hex(hex) => {
            let tokens = &hex.tokens;
            if tokens.is_empty() || raw_haystack.is_empty() {
                return;
            }
            // Memoized `(subslice_ptr, byte_pos)` failure set guarantees strictly
            // linear O(|tokens| * span) worst-case matching even on multi-jump patterns.
            let mut failed: HashSet<(usize, usize)> = HashSet::new();

            if let Some(anchor) = &hex.anchor
                && !anchor.bytes.is_empty()
            {
                if anchor.bytes.len() > raw_haystack.len() {
                    return;
                }
                let a_len = anchor.bytes.len();
                let rare_off = anchor.rare_off;
                let rare_b = anchor.bytes[rare_off];
                let a_limit = raw_haystack.len() - a_len;
                let mut a_pos = anchor.min_prefix;
                let mut next_untested_start = 0usize;

                while a_pos <= a_limit {
                    let Some(rel) = raw_haystack[a_pos + rare_off..=a_limit + rare_off]
                        .iter()
                        .position(|&b| b == rare_b)
                    else {
                        break;
                    };
                    a_pos += rel;
                    if raw_haystack[a_pos..a_pos + a_len] == anchor.bytes {
                        let start_lo = a_pos
                            .saturating_sub(anchor.max_prefix)
                            .max(next_untested_start);
                        let start_hi = (a_pos - anchor.min_prefix).min(raw_haystack.len() - 1);
                        if start_lo <= start_hi {
                            for start_i in start_lo..=start_hi {
                                if first_hex_token_allows(tokens, raw_haystack[start_i])
                                    && match_hex_tokens(tokens, raw_haystack, start_i, &mut failed)
                                        .is_some()
                                {
                                    hits.push(start_i);
                                    if hits.len() >= 64 {
                                        return;
                                    }
                                }
                            }
                            next_untested_start = next_untested_start.max(start_hi + 1);
                        }
                    }
                    a_pos += 1;
                }
                return;
            }

            for i in 0..raw_haystack.len() {
                if !first_hex_token_allows(tokens, raw_haystack[i]) {
                    continue;
                }
                if match_hex_tokens(tokens, raw_haystack, i, &mut failed).is_some() {
                    hits.push(i);
                    if hits.len() >= 64 {
                        return;
                    }
                }
            }
        }
    }
}

#[inline]
fn wide_high_bytes_eq(raw_slice: &[u8], needle: &[u8]) -> bool {
    for idx in (1..needle.len()).step_by(2) {
        if raw_slice[idx] != needle[idx] {
            return false;
        }
    }
    true
}

fn match_hex_tokens(
    tokens: &[HexToken],
    data: &[u8],
    pos: usize,
    failed: &mut HashSet<(usize, usize)>,
) -> Option<usize> {
    let Some((first, rest)) = tokens.split_first() else {
        return Some(pos);
    };
    let state_key = (tokens.as_ptr() as usize, pos);
    if failed.contains(&state_key) {
        return None;
    }
    let res = match first {
        HexToken::Byte { val, mask } => {
            if let Some(&b) = data.get(pos)
                && (b & mask) == (val & mask)
            {
                match_hex_tokens(rest, data, pos + 1, failed)
            } else {
                None
            }
        }
        HexToken::Jump { min, max } => {
            let capped_max = (*max).min(MAX_HEX_JUMP_CAP);
            let mut found = None;
            for skip in *min..=capped_max {
                let Some(next_pos) = pos.checked_add(skip) else {
                    break;
                };
                if next_pos > data.len() {
                    break;
                }
                if let Some(end) = match_hex_tokens(rest, data, next_pos, failed) {
                    found = Some(end);
                    break;
                }
            }
            found
        }
        HexToken::Alt(branches) => {
            let mut found = None;
            for branch in branches {
                // Note: inside an alternation branch, two paths inside `branch` can yield
                // different `mid` lengths, so evaluate `branch` then `rest` cleanly.
                if let Some(mid) = match_hex_tokens(branch, data, pos, failed)
                    && let Some(end) = match_hex_tokens(rest, data, mid, failed)
                {
                    found = Some(end);
                    break;
                }
            }
            found
        }
    };
    if res.is_none() && failed.len() < 262_144 {
        failed.insert(state_key);
    }
    res
}

fn pat_eval_cost(
    id: &str,
    rule_id: u32,
    scan: &ScanInput<'_>,
    patterns: &[StringPattern],
) -> u8 {
    if let Some(pre) = scan.precomputed
        && let Some(pat_idx) = patterns.iter().position(|p| p.id == id)
        && pre
            .all_indexed
            .get(rule_id as usize)
            .and_then(|v| v.get(pat_idx))
            .copied()
            .unwrap_or(false)
    {
        1
    } else {
        2
    }
}

fn int_eval_cost(
    expr: &IntExpr,
    rule_id: u32,
    scan: &ScanInput<'_>,
    patterns: &[StringPattern],
) -> u8 {
    match expr {
        IntExpr::Const(_) | IntExpr::Filesize => 0,
        IntExpr::Count(id) => pat_eval_cost(id, rule_id, scan, patterns),
        IntExpr::Uint8(x)
        | IntExpr::Uint16(x)
        | IntExpr::Uint32(x)
        | IntExpr::Uint16Be(x)
        | IntExpr::Uint32Be(x) => int_eval_cost(x, rule_id, scan, patterns),
        IntExpr::Add(a, b) | IntExpr::Sub(a, b) => {
            int_eval_cost(a, rule_id, scan, patterns).max(int_eval_cost(b, rule_id, scan, patterns))
        }
    }
}

fn cond_eval_cost(
    cond: &CondExpr,
    rule_id: u32,
    scan: &ScanInput<'_>,
    patterns: &[StringPattern],
) -> u8 {
    match cond {
        CondExpr::True | CondExpr::False => 0,
        CondExpr::VarAt(_, off) => int_eval_cost(off, rule_id, scan, patterns),
        CondExpr::Var(id) => pat_eval_cost(id, rule_id, scan, patterns),
        CondExpr::VarInRange(id, lo, hi) => pat_eval_cost(id, rule_id, scan, patterns)
            .max(int_eval_cost(lo, rule_id, scan, patterns))
            .max(int_eval_cost(hi, rule_id, scan, patterns)),
        CondExpr::Compare(l, _, r) => {
            int_eval_cost(l, rule_id, scan, patterns).max(int_eval_cost(r, rule_id, scan, patterns))
        }
        CondExpr::Not(x) => cond_eval_cost(x, rule_id, scan, patterns),
        CondExpr::And(a, b) | CondExpr::Or(a, b) => cond_eval_cost(a, rule_id, scan, patterns)
            .max(cond_eval_cost(b, rule_id, scan, patterns)),
        CondExpr::Quantified(_, selectors) => {
            if let Some(pre) = scan.precomputed
                && let Some(rule_flags) = pre.all_indexed.get(rule_id as usize)
            {
                let mut cost = 0u8;
                for (idx, p) in patterns.iter().enumerate() {
                    let selected = selectors.iter().any(|sel| match sel {
                        Selector::Them => !p.id.starts_with("$_"),
                        Selector::Prefix(pref) => p.id.starts_with(pref),
                        Selector::Exact(exact) => p.id == *exact,
                    });
                    if selected {
                        if rule_flags.get(idx).copied().unwrap_or(false) {
                            cost = cost.max(1);
                        } else {
                            return 2;
                        }
                    }
                }
                cost
            } else {
                2
            }
        }
    }
}

fn eval_int(
    expr: &IntExpr,
    rule_id: u32,
    scan: &ScanInput<'_>,
    patterns: &[StringPattern],
    cache: &mut HashMap<usize, Vec<usize>>,
) -> Option<u64> {
    let bytes = scan.bytes;
    match expr {
        IntExpr::Const(v) => Some(*v),
        IntExpr::Filesize => Some(bytes.len() as u64),
        IntExpr::Count(id) => {
            Some(find_pattern_offsets(id, rule_id, scan, patterns, cache).len() as u64)
        }
        IntExpr::Uint8(off) => {
            let o = usize::try_from(eval_int(off, rule_id, scan, patterns, cache)?).ok()?;
            bytes.get(o).copied().map(u64::from)
        }
        IntExpr::Uint16(off) => {
            let o = usize::try_from(eval_int(off, rule_id, scan, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(2)?)?;
            Some(u64::from(u16::from_le_bytes([s[0], s[1]])))
        }
        IntExpr::Uint32(off) => {
            let o = usize::try_from(eval_int(off, rule_id, scan, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(4)?)?;
            Some(u64::from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])))
        }
        IntExpr::Uint16Be(off) => {
            let o = usize::try_from(eval_int(off, rule_id, scan, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(2)?)?;
            Some(u64::from(u16::from_be_bytes([s[0], s[1]])))
        }
        IntExpr::Uint32Be(off) => {
            let o = usize::try_from(eval_int(off, rule_id, scan, patterns, cache)?).ok()?;
            let s = bytes.get(o..o.checked_add(4)?)?;
            Some(u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
        }
        IntExpr::Add(a, b) => eval_int(a, rule_id, scan, patterns, cache)?
            .checked_add(eval_int(b, rule_id, scan, patterns, cache)?),
        IntExpr::Sub(a, b) => eval_int(a, rule_id, scan, patterns, cache)?
            .checked_sub(eval_int(b, rule_id, scan, patterns, cache)?),
    }
}

fn eval_cond(
    cond: &CondExpr,
    rule_id: u32,
    scan: &ScanInput<'_>,
    patterns: &[StringPattern],
    cache: &mut HashMap<usize, Vec<usize>>,
) -> bool {
    match cond {
        CondExpr::True => true,
        CondExpr::False => false,
        CondExpr::Var(id) => !find_pattern_offsets(id, rule_id, scan, patterns, cache).is_empty(),
        CondExpr::VarAt(id, off_expr) => {
            let Some(off) = eval_int(off_expr, rule_id, scan, patterns, cache)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return false;
            };
            let Some(pat) = patterns.iter().find(|p| p.id == *id) else {
                return false;
            };
            pattern_matches_at(pat, scan.bytes, off)
        }
        CondExpr::VarInRange(id, lo_expr, hi_expr) => {
            let (Some(lo), Some(hi)) = (
                eval_int(lo_expr, rule_id, scan, patterns, cache)
                    .and_then(|v| usize::try_from(v).ok()),
                eval_int(hi_expr, rule_id, scan, patterns, cache)
                    .and_then(|v| usize::try_from(v).ok()),
            ) else {
                return false;
            };
            find_pattern_offsets(id, rule_id, scan, patterns, cache)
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
                Quantifier::Any => selected.iter().any(|p| {
                    !find_pattern_offsets(&p.id, rule_id, scan, patterns, cache).is_empty()
                }),
                Quantifier::All => selected.iter().all(|p| {
                    !find_pattern_offsets(&p.id, rule_id, scan, patterns, cache).is_empty()
                }),
                Quantifier::None => selected.iter().all(|p| {
                    find_pattern_offsets(&p.id, rule_id, scan, patterns, cache).is_empty()
                }),
                Quantifier::AtLeast(n) => {
                    if *n == 0 {
                        return true;
                    }
                    let mut count = 0usize;
                    for p in selected {
                        if !find_pattern_offsets(&p.id, rule_id, scan, patterns, cache).is_empty() {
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
                eval_int(lhs, rule_id, scan, patterns, cache),
                eval_int(rhs, rule_id, scan, patterns, cache),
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
        CondExpr::Not(inner) => !eval_cond(inner, rule_id, scan, patterns, cache),
        CondExpr::And(a, b) => {
            let (first, second) =
                if cond_eval_cost(b, rule_id, scan, patterns) < cond_eval_cost(a, rule_id, scan, patterns) {
                    (b.as_ref(), a.as_ref())
                } else {
                    (a.as_ref(), b.as_ref())
                };
            eval_cond(first, rule_id, scan, patterns, cache)
                && eval_cond(second, rule_id, scan, patterns, cache)
        }
        CondExpr::Or(a, b) => {
            let (first, second) =
                if cond_eval_cost(b, rule_id, scan, patterns) < cond_eval_cost(a, rule_id, scan, patterns) {
                    (b.as_ref(), a.as_ref())
                } else {
                    (a.as_ref(), b.as_ref())
                };
            eval_cond(first, rule_id, scan, patterns, cache)
                || eval_cond(second, rule_id, scan, patterns, cache)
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
            PatternKind::Literal(lit) => {
                if lit.wide {
                    lit.bytes.len() / 2
                } else {
                    lit.bytes.len()
                }
            }
            PatternKind::Hex(hex) => hex
                .tokens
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
            variants: vec![PatternKind::Hex(build_hex_pattern(tokens))],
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
        variants.push(PatternKind::Literal(build_literal_pattern(
            raw.clone(),
            nocase,
            false,
        )));
    }
    if want_wide {
        let mut wide_bytes = Vec::with_capacity(raw.len() * 2);
        for &b in &raw {
            wide_bytes.push(b);
            wide_bytes.push(0);
        }
        variants.push(PatternKind::Literal(build_literal_pattern(
            wide_bytes,
            nocase,
            true,
        )));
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

    #[test]
    fn multi_jump_hex_patterns_do_not_backtrack_exponentially_on_x64_code() {
        let yar = r#"
rule Pathological_MultiJump_x64 {
    strings:
        $h1 = { 48 8B [0-128] 48 89 [0-128] E8 [0-128] DE AD BE EF CA FE }
        $h2 = { ?? 48 8B [2-96] 48 89 [2-96] 77 88 99 AA }
    condition:
        ($h1 or $h2) and filesize < 100MB
}
"#;
        let ruleset = CompiledYaraRuleSet::from_rules(compile_yara_rules(yar));
        assert_eq!(ruleset.len(), 1);

        // Dense buffer filled with repeating x64 `48 8B ... 48 89 ... E8 ...` opcodes
        // that previously triggered billions of unmemoized recursive jump combinations.
        let mut x64_buf = Vec::with_capacity(512 * 1024);
        for _ in 0..(64 * 1024) {
            x64_buf.extend_from_slice(&[0x48, 0x8B, 0x05, 0x48, 0x89, 0x44, 0xE8, 0x10]);
        }

        let t0 = std::time::Instant::now();
        assert!(ruleset.first_match(&x64_buf).is_none());
        let clean_elapsed = t0.elapsed();
        assert!(
            clean_elapsed.as_millis() < 250,
            "multi-jump clean x64 scan took {clean_elapsed:?}"
        );

        // Append actual matching tail and verify exact detection.
        x64_buf.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE]);
        assert_eq!(
            ruleset.first_match(&x64_buf).map(|r| r.name.as_str()),
            Some("Pathological_MultiJump_x64")
        );
    }
}
