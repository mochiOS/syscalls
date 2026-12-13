extern crate std;
use super::{Pie, Plan};
use crate::pie::link_scope::{Object, Scope};
use std::{vec, vec::Vec};

fn put(data: &mut [u8], at: usize, value: u64) {
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

// Three ELF objects: the root needs "a", which imports "f" from "b".
// File-backed relative words at 0x1200 and 0x1210 straddle a bitmap hole.
fn object(index: usize, interpose: bool) -> Vec<u8> {
    let mut data = vec![0u8; 0x1300];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    put(&mut data, 16, 3 | (62 << 16) | (1 << 32));
    put(&mut data, 24, 0x180);
    put(&mut data, 32, 64);
    put(&mut data, 52, 64 | (56 << 16) | (3 << 32));
    for (n, (kind, flags, off, len)) in [
        (1, 5u64, 0, 0x400),
        (1, 6, 0x1000, 0x300),
        (2, 6, 0x1000, 0xc0),
    ]
    .into_iter()
    .enumerate()
    {
        let p = 64 + n * 56;
        put(&mut data, p, kind | (flags << 32));
        for (field, value) in [(8, off), (16, off), (32, len), (40, len), (48, 4096)] {
            put(&mut data, p + field, value);
        }
    }
    let mut tags = vec![(4, 0x200), (5, 0x220), (6, 0x240), (10, 7), (11, 24)];
    if index < 2 {
        tags.push((1, 1 + index as u64 * 2));
    }
    if index > 0 {
        tags.push((14, 2 * index as u64 - 1));
    }
    if index == 1 {
        tags.extend([(7, 0x1100), (8, 72), (9, 24)]);
        for (i, (target, info, addend)) in [
            (0x1200, 8, 0x188),
            (0x1210, 8, 0x190),
            (0x1218, (1 << 32) | 6, 0),
        ]
        .into_iter()
        .enumerate()
        {
            put(&mut data, 0x1100 + i * 24, target);
            put(&mut data, 0x1108 + i * 24, info);
            put(&mut data, 0x1110 + i * 24, addend);
        }
    }
    for (i, (tag, value)) in tags.into_iter().enumerate() {
        put(&mut data, 0x1000 + i * 16, tag);
        put(&mut data, 0x1008 + i * 16, value);
    }
    put(&mut data, 0x200, 1 | (2 << 32));
    put(&mut data, 0x208, 1);
    data[0x220..0x227].copy_from_slice(b"\0a\0b\0f\0");
    put(&mut data, 0x258, 5 | (0x12 << 32));
    if index == 2 || index == 0 && interpose {
        data[0x25e] = 1;
        put(&mut data, 0x260, 0x180);
        put(&mut data, 0x268, 4);
    }
    data
}

fn plan() -> Vec<u8> {
    let mut p = Vec::new();
    for n in [1u32, 0x1300, 1, 2] {
        p.extend(n.to_le_bytes());
    }
    p.push(b'a');
    for word in [0x1200u32, 5, 0, 0, 0, 0, 1, 0x180, 4] {
        p.extend(word.to_le_bytes());
    }
    p.extend((p.len() as u32).to_le_bytes());
    p.extend(b"MPLINK01");
    p
}

fn linked(hints: &[u8], interpose: bool, bias: u64) -> (Vec<u8>, usize, u16) {
    let mut root = object(0, interpose);
    root.extend(hints);
    let a = object(1, false);
    let b = object(2, false);
    let mut images = [&root, &a, &b].map(|i| Pie::parse_object(i).unwrap());
    Pie::prelink(&mut images);
    let count = images[1].prelink.map_or(0, |p| p.count);
    let objects = [0, 1, 2].map(|i| Object {
        name: [b"".as_slice(), b"a", b"b"][i],
        image: &images[i],
        bias: bias + i as u64 * 0x10000,
    });
    let mut order = [0; 3];
    let mut owners = [0; 2];
    let mut scope = Scope::new(&objects, &mut order).unwrap();
    scope.verify_bindings(1, &mut owners);
    let mut bytes = vec![0; scope.bundle_length().unwrap()];
    scope.write_bundle(&mut bytes).unwrap();
    // Reused storage must give the same image, including all padding.
    let mut reused = vec![0xa5; bytes.len() + 13];
    assert_eq!(scope.write_bundle(&mut reused).unwrap(), bytes.len());
    assert_eq!(&reused[..bytes.len()], &bytes);
    assert_eq!(&reused[bytes.len()..], &[0xa5; 13]);
    (bytes, count, owners[1])
}

#[test]
fn prelink_matches_dynamic_link_across_placements_and_interposition() {
    for bias in [0x2000_0000, 0x2314_5000] {
        for interpose in [false, true] {
            let expected = linked(&[], interpose, bias).0;
            let (bytes, count, owner) = linked(&plan(), interpose, bias);
            assert!(bytes == expected);
            assert_eq!(count, 2);
            assert_eq!(owner, if interpose { 0 } else { 2 });
        }
    }
}

#[test]
fn malformed_or_stale_hints_fall_back_without_changing_the_bundle() {
    let bias = 0x2010_0000;
    let expected = linked(&[], false, bias).0;
    let p = plan();
    for length in 0..p.len() {
        assert!(Plan::decode(&p[..length]).is_none());
    }
    for offset in [0, 4, 8, 12, 16, 17, 21, 25, 41, 45, 49, 53, 57] {
        let mut stale = p.clone();
        stale[offset] ^= 2;
        let (bytes, count, owner) = linked(&stale, false, bias);
        assert!(bytes == expected);
        assert_eq!(owner, 0);
        if !(41..=49).contains(&offset) {
            assert_eq!(count, 0);
        }
    }
}
