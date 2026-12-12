//! Keccak-256 (Go: `keccak.go`).

/// The original Keccak-256 (as Ethereum uses it, padding 0x01), not SHA3-256
/// (padding 0x06). It's only needed for the case pattern of Ethereum baits,
/// so it lives here instead of pulling in a crypto module.
pub(super) fn keccak256(mut data: &[u8]) -> [u8; 32] {
    const RATE: usize = 136;
    let mut st = [0u64; 25];
    let mut absorb = |block: &[u8]| {
        for (i, lane) in st.iter_mut().take(RATE / 8).enumerate() {
            *lane ^= u64::from_le_bytes(block[i * 8..i * 8 + 8].try_into().unwrap());
        }
        keccak_f(&mut st);
    };
    while data.len() >= RATE {
        absorb(&data[..RATE]);
        data = &data[RATE..];
    }
    let mut last = [0u8; RATE];
    last[..data.len()].copy_from_slice(data);
    last[data.len()] ^= 0x01;
    last[RATE - 1] ^= 0x80;
    absorb(&last);
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

// Rotation offsets and lane order for the combined rho and pi steps.
const KECCAK_ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f(a: &mut [u64; 25]) {
    let mut c = [0u64; 5];
    for rc in KECCAK_RC {
        // theta
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                a[y + x] ^= d;
            }
        }
        // rho and pi
        let mut t = a[1];
        for i in 0..24 {
            let j = KECCAK_PI[i];
            let next = a[j];
            a[j] = t.rotate_left(KECCAK_ROT[i]);
            t = next;
        }
        // chi
        for y in (0..25).step_by(5) {
            c.copy_from_slice(&a[y..y + 5]);
            for x in 0..5 {
                a[y + x] = c[x] ^ (!c[(x + 1) % 5] & c[(x + 2) % 5]);
            }
        }
        // iota
        a[0] ^= rc;
    }
}
