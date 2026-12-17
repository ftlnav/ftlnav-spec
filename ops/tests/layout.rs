#![cfg(target_os = "linux")]

use ftlnav_ops::instance::{Layout, Product};
use std::{env, fs, os::unix::fs::MetadataExt, path::PathBuf, process::Command};

// Run each environment in a new process so other tests never see our XDG roots.
#[test]
fn layout_matrix() {
    for case in ["default", "relative", "absolute", "share"] {
        let home = tempfile::tempdir().unwrap();
        let mut child = Command::new(env::current_exe().unwrap());
        child
            .args(["--exact", "layout_child", "--nocapture"])
            .env_clear()
            .env("HOME", home.path())
            .env("LAYOUT_CASE", case);
        for (key, folder) in [
            ("XDG_CONFIG_HOME", "config"),
            ("XDG_STATE_HOME", "state"),
            ("XDG_CACHE_HOME", "cache"),
        ] {
            match case {
                "relative" => {
                    child.env(key, folder);
                }
                "absolute" => {
                    child.env(key, home.path().join(folder));
                }
                "share" if key == "XDG_STATE_HOME" => {
                    child.env(key, home.path().join(".local/share"));
                }
                _ => {}
            }
        }
        assert!(child.status().unwrap().success(), "{case}");
    }
}

#[test]
fn layout_child() {
    let Ok(case) = env::var("LAYOUT_CASE") else {
        return;
    };
    let home = PathBuf::from(env::var_os("HOME").unwrap());
    let base = match case.as_str() {
        "absolute" => "state",
        "share" => ".local/share",
        _ => ".local/state",
    };
    for product in [Product::Hub, Product::Outpost] {
        let root = home.join(base).join(product.executable());
        let share = home.join(".local/share").join(product.executable());
        let named = Layout::resolve(product, Some("lab"), None).unwrap();
        assert_eq!(named.state, root.join("lab"));
        assert_eq!(
            named.config,
            home.join(if case == "absolute" {
                "config"
            } else {
                ".config"
            })
            .join("ftlnav")
        );
        assert_eq!(
            named.cache,
            home.join(if case == "absolute" {
                "cache"
            } else {
                ".cache"
            })
            .join("ftlnav")
        );
        assert!(!root.exists());
        let resolve = || Layout::resolve(product, None, None);
        let current = root.join("default");
        assert_eq!(resolve().unwrap().state, current);
        let legacy = share.join("default");
        let mark = |path: &std::path::Path, identity: &str| {
            fs::create_dir_all(path).unwrap();
            let marker = path.join("instance.json");
            fs::write(&marker, identity).unwrap();
            fs::metadata(marker).unwrap().ino()
        };
        let old_id = mark(&legacy, "share-id");
        assert_eq!(resolve().unwrap().state, legacy);
        assert_eq!(resolve().unwrap().legacy, case != "share");
        let root_id = mark(&root, "root-id");
        assert!(resolve().is_err());
        assert_eq!(
            Layout::resolve(product, Some("lab"), None).unwrap().state,
            named.state
        );
        for (path, id, text) in [(&legacy, old_id, "share-id"), (&root, root_id, "root-id")] {
            let selected = Layout::resolve(product, None, Some(path.clone())).unwrap();
            assert_eq!(&selected.state, path);
            let marker = selected.state.join("instance.json");
            assert_eq!(fs::metadata(&marker).unwrap().ino(), id);
            assert_eq!(fs::read_to_string(marker).unwrap(), text);
        }
        fs::remove_file(legacy.join("instance.json")).unwrap();
        assert_eq!(resolve().unwrap().state, root);
        mark(&current, "new-id");
        assert!(resolve().is_err());
        fs::remove_file(root.join("instance.json")).unwrap();
        assert_eq!(resolve().unwrap().state, current);
        assert_eq!(resolve().unwrap().list().unwrap().len(), 1);
    }
}
