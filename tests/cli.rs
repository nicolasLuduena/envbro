use assert_cmd::Command;
use predicates::prelude::*;
use std::fs;
use tempfile::tempdir;

#[test]
fn test_register_and_list() {
    let temp_dir = tempdir().unwrap();
    let root = temp_dir.path().to_str().unwrap();

    // Create a dummy env file
    let src_env = temp_dir.path().join(".env.test");
    fs::write(&src_env, "FOO=bar").unwrap();

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_envbro"));
    cmd.env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("register")
        .arg("myproject")
        .arg("prod")
        .args(["--describe", "FOO=for tests"])
        .arg("--path")
        .arg(src_env.to_str().unwrap())
        .assert()
        .success()
        .stderr(predicate::str::contains("registered successfully"));

    // Verify it exists in the store via list
    let mut cmd_list = Command::new(env!("CARGO_BIN_EXE_envbro"));
    cmd_list
        .env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("myproject"))
        .stdout(predicate::str::contains("prod"));
}

#[test]
fn test_set() {
    let temp_dir = tempdir().unwrap();
    let root = temp_dir.path().to_str().unwrap();
    let cwd = tempdir().unwrap();

    // Setup store with one env using register
    let env_src = temp_dir.path().join("source.env");
    fs::write(&env_src, "SECRET=123").unwrap();

    Command::new(env!("CARGO_BIN_EXE_envbro"))
        .env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("register")
        .arg("myproject")
        .arg("dev")
        .args(["--describe", "SECRET=for tests"])
        .arg("--path")
        .arg(env_src.to_str().unwrap())
        .assert()
        .success();

    // Run set command
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_envbro"));
    cmd.current_dir(cwd.path())
        .env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("set")
        .arg("myproject")
        .arg("dev")
        .assert()
        .success()
        .stderr(predicate::str::contains("dev set"));

    // Verify file copied to CWD and is decrypted
    let target = cwd.path().join("source.env"); // register uses filename
    assert!(target.exists());
    assert_eq!(fs::read_to_string(target).unwrap(), "SECRET=123");
}

#[test]
fn test_remove() {
    let temp_dir = tempdir().unwrap();
    let root = temp_dir.path().to_str().unwrap();

    // Setup store with register
    let env_src = temp_dir.path().join("source.env");
    fs::write(&env_src, "DELETE_ME=1").unwrap();

    Command::new(env!("CARGO_BIN_EXE_envbro"))
        .env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("register")
        .arg("myproject")
        .arg("test")
        .args(["--describe", "DELETE_ME=for tests"])
        .arg("--path")
        .arg(env_src.to_str().unwrap())
        .assert()
        .success();

    // Run remove with --force
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_envbro"));
    cmd.env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("rm")
        .arg("myproject")
        .arg("test")
        .arg("--force")
        .assert()
        .success()
        .stderr(predicate::str::contains("Removed env: test"));

    // Verify removed via list
    Command::new(env!("CARGO_BIN_EXE_envbro"))
        .env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("list")
        .assert()
        .success()
        .stdout(predicate::str::contains("myproject").not());
}

#[test]
fn test_set_missing_env_fails() {
    let temp_dir = tempdir().unwrap();
    let cwd = tempdir().unwrap();

    Command::new(env!("CARGO_BIN_EXE_envbro"))
        .current_dir(cwd.path())
        .env("ENVBRO_ROOT", temp_dir.path())
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("set")
        .arg("nope")
        .arg("dev")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Environment not found"));
}

#[test]
fn test_wrong_passphrase_fails() {
    let temp_dir = tempdir().unwrap();
    let root = temp_dir.path().to_str().unwrap();
    let env_src = temp_dir.path().join("source.env");
    fs::write(&env_src, "KEY=VALUE").unwrap();

    Command::new(env!("CARGO_BIN_EXE_envbro"))
        .env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "testpass")
        .arg("register")
        .arg("myproject")
        .arg("staging")
        .args(["--describe", "KEY=for tests"])
        .arg("--path")
        .arg(env_src.to_str().unwrap())
        .assert()
        .success();

    Command::new(env!("CARGO_BIN_EXE_envbro"))
        .env("ENVBRO_ROOT", root)
        .env("ENVBRO_PASSPHRASE", "wrongpass")
        .args(["run", "myproject/staging", "--", "printenv", "KEY"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("VALUE").not())
        .stderr(predicate::str::contains("Wrong passphrase"));
}
