const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
const BASE: usize = 36;

fn char_to_digit(b: u8) -> usize {
    match b {
        b'0'..=b'9' => (b - b'0') as usize,
        b'a'..=b'z' => (b - b'a') as usize + 10,
        _ => 0,
    }
}

fn digit_to_char(d: usize) -> char {
    ALPHABET[d.min(BASE - 1)] as char
}

/// Computes a lexicographically ordered midpoint string strictly between `before` and `after`.
pub fn rank_between(before: Option<&str>, after: Option<&str>) -> String {
    match (before, after) {
        (None, None) => "n".to_owned(),
        (Some(a), None) => midpoint(a, "zzzzzzzz"),
        (None, Some(b)) => midpoint("0", b),
        (Some(a), Some(b)) => {
            if a < b {
                midpoint(a, b)
            } else {
                midpoint(b, a)
            }
        }
    }
}

fn midpoint(a: &str, b: &str) -> String {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let max_len = ab.len().max(bb.len());
    let mut out = String::with_capacity(max_len + 2);

    for i in 0..max_len {
        let da = ab.get(i).copied().map(char_to_digit).unwrap_or(0);
        let db = bb.get(i).copied().map(char_to_digit).unwrap_or(BASE - 1);
        if da == db {
            out.push(digit_to_char(da));
            continue;
        }
        if db > da + 1 {
            out.push(digit_to_char((da + db) / 2));
            return out;
        }
        out.push(digit_to_char(da));
        let mut j = i + 1;
        loop {
            let next_a = ab.get(j).copied().map(char_to_digit).unwrap_or(0);
            let mid = (next_a + BASE) / 2;
            if mid > next_a && mid < BASE {
                out.push(digit_to_char(mid));
                return out;
            }
            out.push(digit_to_char(next_a));
            j += 1;
            if j > max_len + 8 {
                out.push('n');
                return out;
            }
        }
    }
    out.push('n');
    out
}

/// Generates `count` evenly spaced LexoRank keys for rebalancing a column.
pub fn rebalance_ranks(count: usize) -> Vec<String> {
    if count == 0 {
        return Vec::new();
    }
    let max_val: u64 = (BASE as u64).pow(4) - 1;
    let step = (max_val / (count as u64 + 1)).max(1);
    (1..=count)
        .map(|i| encode_fixed4((i as u64).saturating_mul(step).min(max_val)))
        .collect()
}

fn encode_fixed4(mut v: u64) -> String {
    let mut buf = ['0'; 4];
    for i in (0..4).rev() {
        buf[i] = digit_to_char((v % BASE as u64) as usize);
        v /= BASE as u64;
    }
    buf.into_iter().collect()
}

pub fn needs_rebalance(rank: &str) -> bool {
    rank.len() > 24
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequential_and_interleaved_ordering_holds() {
        let mut ranks = vec![rank_between(None, None)];
        for _ in 0..50 {
            let next = rank_between(ranks.last().map(String::as_str), None);
            assert!(next > *ranks.last().unwrap());
            ranks.push(next);
        }
        for i in 0..20 {
            let mid = rank_between(Some(&ranks[i]), Some(&ranks[i + 1]));
            assert!(mid > ranks[i] && mid < ranks[i + 1]);
        }
        let rebalanced = rebalance_ranks(ranks.len());
        for w in rebalanced.windows(2) {
            assert!(w[0] < w[1]);
        }
    }
}
