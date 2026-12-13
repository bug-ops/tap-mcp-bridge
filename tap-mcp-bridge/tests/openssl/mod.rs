//! The `openssl` command line as an implementation independent of the bridge. Shared with the
//! server tests.

use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
};

/// Salt length of RSA-PSS with SHA-256 and a 2048-bit key when it is as long as possible.
pub const MAX_SALT: usize = 222;
/// Salt length of JWS `PS256`: the digest length.
pub const DIGEST_SALT: usize = 32;

/// An RSA key generated for one test and removed from disk when dropped.
pub struct RsaKey {
    pub dir: PathBuf,
    /// Unencrypted PKCS#8 DER.
    pub pkcs8_der: Vec<u8>,
}

/// A number no other call in this process gets.
fn unique() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub fn run(args: &[&str]) -> (bool, Vec<u8>) {
    let output = Command::new("openssl").args(args).output().expect("run openssl");
    (output.status.success(), output.stdout)
}

/// Creates a new directory that only the current user can enter; fails if the path exists.
#[cfg(unix)]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

/// Creates a new directory; fails if the path exists. The temporary directory of a Windows user
/// is already private.
#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}

impl RsaKey {
    pub fn generate(bits: u32) -> Self {
        let (ok, random) = run(&["rand", "-hex", "16"]);
        assert!(ok);
        let random = String::from_utf8(random).expect("hex");
        let dir = std::env::temp_dir().join(format!("tap-rsa-{}", random.trim()));
        create_private_dir(&dir).expect("key directory");
        let mut key = Self { dir, pkcs8_der: Vec::new() };
        let (pem, der) = (key.path("key.pem"), key.path("key.der"));
        let size = format!("rsa_keygen_bits:{bits}");
        assert!(run(&["genpkey", "-algorithm", "RSA", "-pkeyopt", &size, "-out", &pem]).0);
        assert!(
            run(&["pkcs8", "-topk8", "-nocrypt", "-in", &pem, "-outform", "DER", "-out", &der]).0
        );
        assert!(run(&["pkey", "-in", &pem, "-pubout", "-out", &key.path("pub.pem")]).0);
        key.pkcs8_der = std::fs::read(&der).expect("private key");
        // A key shared through a static is never dropped, so no private file may outlive this.
        for private in [pem, der] {
            std::fs::remove_file(private).expect("remove private key");
        }
        key
    }

    pub fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().expect("UTF-8 path").to_owned()
    }

    /// Whether `signature` is RSA-PSS-SHA256 over `message` with exactly this salt length.
    pub fn verifies(&self, message: &[u8], signature: &[u8], salt: usize) -> bool {
        // Tests of one binary share a key and run in parallel.
        let call = unique();
        let (message_path, signature_path) =
            (self.path(&format!("message-{call}")), self.path(&format!("signature-{call}")));
        std::fs::write(&message_path, message).expect("message");
        std::fs::write(&signature_path, signature).expect("signature");
        let salt = format!("rsa_pss_saltlen:{salt}");
        run(&[
            "dgst",
            "-sha256",
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            &salt,
            "-sigopt",
            "rsa_mgf1_md:sha256",
            "-verify",
            &self.path("pub.pem"),
            "-signature",
            &signature_path,
            &message_path,
        ])
        .0
    }
}

impl Drop for RsaKey {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.dir));
    }
}
