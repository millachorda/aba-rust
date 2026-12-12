//! Go: `nrpt_windows_test.go`.

use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_ALL_ACCESS, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ,
};

use super::minertrap_test::setup;
use super::nrpt_windows::*;
use super::{ADDR, namespaces, pools};

fn delete_tree(root: HKEY, path: &str) {
    if let Ok(k) = Key::open(root, path, KEY_ALL_ACCESS) {
        for s in k.sub_key_names().unwrap_or_default() {
            delete_tree(k.0, &s);
        }
    }
    let _ = delete_key(root, path);
}

/// Deletes the throwaway key when dropped (Go: `t.Cleanup`).
struct TestBase(String);

impl Drop for TestBase {
    fn drop(&mut self) {
        delete_tree(HKEY_CURRENT_USER, &self.0);
    }
}

/// The rules are written to a throwaway key under HKEY_CURRENT_USER, never to
/// the real NRPT store: no administrator rights needed, nothing to clean up.
/// Still a registry change, so it runs only on a test VM.
#[test]
#[ignore = "VM only"]
fn nrpt_apply_remove() {
    setup();
    let tb = TestBase(format!(r"Software\ABA-test-nrpt-{}", std::process::id()));
    let base = format!(r"{}\DnsPolicyConfig", tb.0);
    let hkcu = HKEY_CURRENT_USER;
    let other_name = r"{11111111-2222-3333-4444-555555555555}";
    // Someone else's rule (a VPN's) is there first, and must survive everything.
    let other = Key::create(hkcu, &format!(r"{base}\{other_name}")).unwrap();
    other
        .set(
            "Name",
            windows::Win32::System::Registry::REG_MULTI_SZ,
            &encode_multi_sz(&[".corp.example".into()]).unwrap(),
        )
        .unwrap();
    drop(other);

    let rs = rules();
    assert!(apply_at(hkcu, &base, &rs, ADDR).unwrap(), "first apply");
    let n = count_at(hkcu, &base).unwrap();
    assert!(
        n == rs.len() && n == expected(),
        "{n} rules, want {}",
        rs.len()
    );
    // Everything is in each rule, as Windows wants it.
    let mut all = Vec::new();
    for i in 0..rs.len() {
        let k = Key::open(hkcu, &format!(r"{base}\{}", rule_name(i)), KEY_QUERY_VALUE).unwrap();
        let names = k.get_strings("Name").unwrap_or_default();
        let srv = k.get_string("GenericDNSServers").unwrap_or_default();
        let opts = k.get_int("ConfigOptions").unwrap_or_default();
        assert!(
            srv == ADDR && opts == 8 && !names.is_empty() && names.len() <= PER_RULE,
            "rule {i}: {srv:?} {opts} {} names",
            names.len()
        );
        all.extend(names);
    }
    assert_eq!(all, namespaces());
    // The names read back are the list, in its order.
    assert_eq!(installed_at(hkcu, &base), pools());
    // Idempotent: nothing to change the second time.
    assert!(!apply_at(hkcu, &base, &rs, ADDR).unwrap(), "second apply");
    // Repairs a changed rule, and drops one left from a longer list.
    let k = Key::open(hkcu, &format!(r"{base}\{}", rule_name(0)), KEY_SET_VALUE).unwrap();
    k.set(
        "GenericDNSServers",
        REG_SZ,
        &"8.8.8.8\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    drop(k);
    drop(Key::create(hkcu, &format!(r"{base}\{}", rule_name(rs.len() + 3))).unwrap());
    assert!(apply_at(hkcu, &base, &rs, ADDR).unwrap(), "repair");
    assert_eq!(count_at(hkcu, &base).unwrap(), rs.len());
    assert!(
        policy_rules_active(hkcu, &base),
        "the other rule wasn't seen"
    );
    // Removing takes all of ABA's and nothing else, twice over.
    let (n, e) = remove_at(hkcu, &base);
    assert!(e.is_none() && n == rs.len(), "remove: {n} {e:?}");
    let (n, e) = remove_at(hkcu, &base);
    assert!(e.is_none() && n == 0, "second remove: {n} {e:?}");
    assert_eq!(count_at(hkcu, &base).unwrap(), 0);
    assert!(
        Key::open(hkcu, &format!(r"{base}\{other_name}"), KEY_QUERY_VALUE).is_ok(),
        "the other rule was removed"
    );
    // Nothing there at all: fine.
    let (n, e) = remove_at(hkcu, &format!(r"{base}\nope"));
    assert!(e.is_none() && n == 0, "missing key: {n} {e:?}");
}

#[test]
fn rule_names() {
    for i in 0..20 {
        let n = rule_name(i);
        assert!(
            n.len() == 38 && is_ours(&n),
            "{n:?} isn't a GUID-shaped name of ours"
        );
    }
    assert!(
        !is_ours("{11111111-2222-3333-4444-555555555555}"),
        "someone else's rule taken for ABA's"
    );
}

/// Not in the Go tests: the REG_MULTI_SZ coding the (VM-only) test above
/// relies on, checked here without touching the registry.
#[test]
fn multi_sz_round_trip() {
    let list: Vec<String> = vec!["a.example".into(), ".a.example".into(), "ü".into()];
    let b = encode_multi_sz(&list).unwrap();
    let w: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    assert_eq!(w.last(), Some(&0));
    assert_eq!(decode_multi_sz(&w), list);
    assert!(decode_multi_sz(&[]).is_empty());
    assert!(encode_multi_sz(&["a\0b".into()]).is_err());
    // A last string with no NUL of its own is dropped, as Go does.
    assert_eq!(decode_multi_sz(&[b'a' as u16, 0, b'b' as u16]), ["a"]);
}

#[test]
fn rules_split() {
    setup();
    let rs = rules();
    assert_eq!(rs.concat(), namespaces());
    assert!(rs.iter().all(|r| !r.is_empty() && r.len() <= PER_RULE));
}
