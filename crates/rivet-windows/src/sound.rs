//! Soft, non-intrusive synthesized notification chime played asynchronously via Win32 PlaySoundW.
use std::f32::consts::TAU;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use windows::Win32::Media::Audio::{PlaySoundW, SND_ASYNC, SND_MEMORY, SND_NODEFAULT};
use windows::core::PCWSTR;

const SAMPLE_RATE: u32 = 44_100;
const CHIME_COOLDOWN: Duration = Duration::from_secs(3);

/// Synthesizes a warm, gentle two-note glass/marimba chime (~300ms, F5 -> A5) as a 16-bit PCM WAV.
fn build_chime_wav() -> Vec<u8> {
    let total_samples = (SAMPLE_RATE as f32 * 0.31) as usize;
    let mut pcm = Vec::with_capacity(total_samples * 2);

    let note1_freq = 698.46_f32; // F5
    let note2_freq = 880.00_f32; // A5 (soft major third)
    let note2_start = 0.075_f32;

    for i in 0..total_samples {
        let t = i as f32 / SAMPLE_RATE as f32;
        let mut sample = 0.0_f32;

        // First soft note (F5)
        let attack1 = (t / 0.008).min(1.0);
        let env1 = attack1 * (-t * 15.5).exp();
        let h1 = attack1 * (-t * 28.0).exp();
        sample +=
            env1 * (TAU * note1_freq * t).sin() + 0.14 * h1 * (TAU * note1_freq * 2.0 * t).sin();

        // Second soft note (A5) overlapping gently
        if t >= note2_start {
            let t2 = t - note2_start;
            let attack2 = (t2 / 0.010).min(1.0);
            let env2 = attack2 * (-t2 * 13.0).exp();
            let h2 = attack2 * (-t2 * 24.0).exp();
            sample += 0.90 * env2 * (TAU * note2_freq * t2).sin()
                + 0.10 * h2 * (TAU * note2_freq * 2.0 * t2).sin();
        }

        // Smooth 10ms tail fade-out to prevent any click
        let rem = (total_samples - 1 - i) as f32 / SAMPLE_RATE as f32;
        let tail = (rem / 0.010).min(1.0);

        let scaled = (sample * 0.19 * tail).clamp(-1.0, 1.0);
        let s16 = (scaled * i16::MAX as f32) as i16;
        pcm.extend_from_slice(&s16.to_le_bytes());
    }

    let data_len = pcm.len() as u32;
    let riff_len = 36 + data_len;
    let byte_rate = SAMPLE_RATE * 2;
    let mut wav = Vec::with_capacity(44 + pcm.len());
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&riff_len.to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes()); // PCM chunk size
    wav.extend_from_slice(&1u16.to_le_bytes()); // PCM format
    wav.extend_from_slice(&1u16.to_le_bytes()); // mono
    wav.extend_from_slice(&SAMPLE_RATE.to_le_bytes());
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes()); // block align
    wav.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(&pcm);
    wav
}

fn chime_bytes() -> &'static [u8] {
    static WAV: OnceLock<Vec<u8>> = OnceLock::new();
    WAV.get_or_init(build_chime_wav)
}

/// Plays the soft chime immediately (used for settings preview / test notification).
pub fn play_preview() {
    let wav = chime_bytes();
    unsafe {
        let _ = PlaySoundW(
            PCWSTR(wav.as_ptr().cast()),
            None,
            SND_MEMORY | SND_ASYNC | SND_NODEFAULT,
        );
    }
}

/// Plays the soft chime with a 3-second cooldown so burst blocks never spam audio.
pub fn play_notification_chime() {
    static LAST: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
    let now = Instant::now();
    let lock = LAST.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        if guard.is_some_and(|prev| now.duration_since(prev) < CHIME_COOLDOWN) {
            return;
        }
        *guard = Some(now);
    }
    play_preview();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chime_wav_has_valid_header_and_nonzero_pcm() {
        let wav = chime_bytes();
        assert!(wav.len() > 44);
        assert_eq!(&wav[0..4], b"RIFF");
        assert_eq!(&wav[8..12], b"WAVE");
        assert_eq!(&wav[36..40], b"data");
        assert!(wav[44..].iter().any(|&b| b != 0));
    }
}
