//! Files with private keys.

use std::{env, fs, io::ErrorKind, os::unix::fs::PermissionsExt};

use hapteron::Signer;
use hapteron_engine::{SIGNATURES, open_key_file, read_key_file, write_key_file};

#[test]
fn every_algorithm() {
    let dir = env::temp_dir().join(format!("hapteron-keys-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (name, id) in SIGNATURES {
        let (path, private) = (dir.join(name), hapteron_rustcrypto::generate(id).unwrap());
        write_key_file(&path, id, &private).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let (algorithm, again) = open_key_file(&path).unwrap();
        assert_eq!((algorithm, &again[..]), (id, &private[..]));
        let authority = |private| hapteron_rustcrypto::signer(id, private).unwrap().authority().to_vec();
        assert_eq!(authority(&again), authority(&private));

        // A key is never overwritten, because nobody could get it back.
        assert_eq!(write_key_file(&path, id, &[1]).unwrap_err().kind(), ErrorKind::AlreadyExists);
        assert_eq!(open_key_file(&path).unwrap().1[..], private[..]);
    }
    let path = dir.join("ed25519");
    for mode in [0o640, 0o604, 0o620] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        let error = open_key_file(&path).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        assert!(error.to_string().contains(path.to_str().unwrap()), "{error}");
    }
    for (path, kind) in [("missing", ErrorKind::NotFound), (".", ErrorKind::PermissionDenied)] {
        let error = open_key_file(dir.join(path)).err().unwrap();
        assert!(error.kind() == kind && error.to_string().contains(dir.to_str().unwrap()), "{error}");
    }
    assert_eq!(write_key_file(dir.join("x"), 12345, &[1]).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert!(!dir.join("x").exists());
}

#[test]
fn what_a_key_file_says() {
    let read = |text: &str| read_key_file(text.as_bytes()).map(|(id, private)| (id, private.to_vec()));
    let ed25519 = SIGNATURES.iter().find(|(name, _)| *name == "ed25519").unwrap().1;
    let key = Some((ed25519, vec![0, 0x1f, 0xff]));
    for text in [
        "ed25519 001fff",
        "# a comment\n\n  # and one more\ned25519 001FFF\nnothing after it counts",
        "ed25519  001fff\r\n",
    ] {
        assert_eq!(read(text), key, "{text}");
    }
    for text in ["", "# only a comment", "ed25519", "ed25519 001ff", "ed25519 001fxx", "rsa 001fff", "001fff"] {
        assert_eq!(read(text), None, "{text}");
    }
    assert!(read_key_file(&[0xff, 0xfe]).is_none());
}
