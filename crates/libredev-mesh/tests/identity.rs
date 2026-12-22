use std::path::{Path, PathBuf};

use base64::Engine as _;
use ed25519_dalek::{Signature, VerifyingKey};
use libredev_mesh::Node;
use uuid::Uuid;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("libredev-mesh-identity-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn persisted_identity_preserves_keys_and_connection_bound_proofs() {
    let dir = TestDir::new();
    let created = Node::load_or_create(dir.path()).expect("create identity");
    let key_path = Node::key_path(dir.path());
    assert_eq!(key_path, dir.path().join("mesh").join("node.key"));

    let loaded = Node::load(dir.path()).expect("load identity");
    assert_eq!(loaded.node_id(), created.node_id());
    assert_eq!(loaded.public_key(), created.public_key());
    assert_eq!(loaded.identity_pub(), created.identity_pub());
    assert_eq!(
        created.to_string(),
        format!(
            "node:pub:{}",
            base64::engine::general_purpose::STANDARD.encode(created.public_key().as_bytes())
        )
    );

    let nonce = [0x5au8; 32];
    let proof = created.node_proof(&nonce);
    let mut signed_message = nonce.to_vec();
    signed_message.extend_from_slice(created.public_key().as_bytes());
    let verifying_key =
        VerifyingKey::from_bytes(&created.identity_pub()).expect("valid public key");
    let signature = Signature::from_slice(&proof).expect("64-byte proof");
    verifying_key
        .verify_strict(&signed_message, &signature)
        .expect("proof signs nonce || node_pub");
    assert!(
        Node::verify_proof(
            &created.identity_pub(),
            created.public_key().as_bytes(),
            &[0x5bu8; 32],
            &proof,
        )
        .is_err(),
        "a proof must not validate for another connection nonce"
    );

    let original_bytes = std::fs::read(&key_path).expect("read key file");
    loaded.save(dir.path()).expect("rewrite identity");
    assert_eq!(
        std::fs::read(&key_path).expect("read rewritten key"),
        original_bytes
    );
    assert_eq!(
        Node::load_or_create(dir.path())
            .expect("reload existing identity")
            .public_key(),
        created.public_key()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        assert_eq!(
            std::fs::metadata(&key_path)
                .expect("key metadata")
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        for mode in [0o644, 0o4600] {
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(mode))
                .expect("loosen key permissions");
            assert!(Node::load(dir.path()).is_err(), "accepted mode {mode:04o}");
            assert!(loaded.save(dir.path()).is_err(), "saved mode {mode:04o}");
            assert_eq!(
                std::fs::read(&key_path).expect("rejected save must not truncate"),
                original_bytes
            );
        }
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("restore key permissions");
    }
}
