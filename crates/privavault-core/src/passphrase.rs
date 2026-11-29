//! Passphrases made of random words from the EFF large wordlist (7776 words, about 12.9 bits each).
//! Wordlist: Electronic Frontier Foundation, CC BY 3.0 US, https://www.eff.org/dice

use crate::error::{Error, Result};
use zeroize::Zeroizing;

const WORDS: &str = include_str!("../data/eff_large_wordlist.txt");

fn words() -> Vec<&'static str> {
    WORDS.lines().filter(|l| !l.is_empty()).collect()
}

/// `count` random words joined with `-`, picked uniformly with the OS random generator.
pub fn generate_passphrase(count: usize) -> Result<Zeroizing<String>> {
    let w = words();
    let n = w.len() as u32;
    let limit = (u16::MAX as u32 + 1) / n * n; // reject the top so every word is equally likely
    let mut out = Zeroizing::new(String::new());
    for i in 0..count {
        let index = loop {
            let mut b = [0u8; 2];
            getrandom::fill(&mut b).map_err(|_| Error::InvalidParams("OS random generator failed"))?;
            let v = u16::from_le_bytes(b) as u32;
            if v < limit {
                break v % n;
            }
        };
        if i > 0 {
            out.push('-');
        }
        out.push_str(w[index as usize]);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_has_7776_unique() {
        let w = words();
        assert_eq!(w.len(), 7776);
        assert_eq!(w.iter().collect::<std::collections::HashSet<_>>().len(), 7776);
    }

    #[test]
    fn five_words() {
        let p = generate_passphrase(5).unwrap();
        let parts: Vec<&str> = p.split('-').collect();
        assert_eq!(parts.len(), 5);
        let w = words();
        assert!(parts.iter().all(|x| w.contains(x)));
    }

    #[test]
    fn not_repeating() {
        assert_ne!(*generate_passphrase(5).unwrap(), *generate_passphrase(5).unwrap());
    }
}
