use anyhow::{Context, Result};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Get the path to the token file
pub fn get_token_path() -> Result<PathBuf> {
    let state_dir = if let Ok(dir) = std::env::var("XDG_STATE_HOME") {
        PathBuf::from(dir)
    } else {
        let home = std::env::var("HOME").context("HOME environment variable not set")?;
        PathBuf::from(home).join(".local/state")
    };

    // The directory holds a session token: only its owner may list it.
    let keystone_dir = state_dir.join("keystone");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&keystone_dir)
        .context("Failed to create keystone state directory")?;

    Ok(keystone_dir.join("token"))
}

/// Save token to file with 0600 permissions
pub fn save_token(token: &str) -> Result<()> {
    write_private(&get_token_path()?, token)
}

/// Write `contents` to a file only its owner can read, at every moment: a new
/// file is created 0600, and an existing one is narrowed before the token is
/// written into it.
fn write_private(path: &Path, contents: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .context("Failed to open token file")?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .context("Failed to set token file permissions")?;
    file.set_len(0).context("Failed to truncate token file")?;
    file.write_all(contents.as_bytes())
        .context("Failed to write token file")?;
    Ok(())
}

/// Load token from file
pub fn load_token() -> Result<String> {
    let token_path = get_token_path()?;
    let token = fs::read_to_string(&token_path)
        .context("Failed to read token file. Use 'keystonectl login' to authenticate.")?;

    Ok(token.trim().to_string())
}

/// Get token from argument, environment variable, or stored file
pub fn get_token(mut token_arg: Option<String>) -> Result<String> {
    if let Some(token) = token_arg.take() {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    if let Ok(token) = std::env::var("KEYSTONE_TOKEN") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    load_token()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_token_from_file_when_env_is_empty() {
        let tmp = tempfile::tempdir().expect("tempdir");
        unsafe {
            std::env::set_var("XDG_STATE_HOME", tmp.path());
            std::env::set_var("KEYSTONE_TOKEN", "");
        }

        save_token("abc123\n").expect("save_token");

        let token = get_token(None).expect("get_token");
        assert_eq!(token, "abc123");
    }

    #[test]
    fn an_existing_readable_token_file_is_made_private_before_writing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("token");
        fs::write(&path, "old-and-much-longer-token").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        write_private(&path, "new").unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), "new");
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
