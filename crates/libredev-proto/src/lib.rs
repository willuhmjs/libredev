//! Generated protocol types for provisioner services and mesh coordination.
//!
//! Provisioner wire definitions follow spec 06. Mesh wire definitions follow
//! spec 08 and are shared by the coordination core and its transport adapters.

/// `libredev.provisioner.v1`: provisioner daemon protocol and the internal
/// provisioner session service.
pub mod provisioner {
    pub mod v1 {
        // Prost and tonic emit style-heavy documentation and service boilerplate.
        #![allow(clippy::all, clippy::pedantic)]

        tonic::include_proto!("libredev.provisioner.v1");
    }
}

/// `libredev.mesh.v1`: length-prefixed coordination envelopes and messages.
pub mod mesh {
    pub mod v1 {
        #![allow(clippy::all, clippy::pedantic)]

        tonic::include_proto!("libredev.mesh.v1");
    }
}

pub use provisioner::v1;

#[cfg(test)]
mod tests {
    use super::v1::*;
    use prost::Message as _;

    #[test]
    fn proto_types_encode_and_decode() {
        let job = AcquiredJob {
            job_id: "0196e2c0-0000-7000-8000-000000000001".into(),
            created_at_ms: 1_700_000_000_000,
            provisioner: "terraform".into(),
            user_name: "alice".into(),
            template_source_archive: Vec::new(),
            trace_metadata: std::collections::HashMap::default(),
            r#type: Some(acquired_job::Type::TemplateImport(TemplateImportJob {
                metadata: Some(Metadata {
                    workspace_name: "dev".into(),
                    ..Default::default()
                }),
                user_variable_values: vec![VariableValue {
                    name: "region".into(),
                    value: "eu".into(),
                    sensitive: false,
                }],
            })),
        };
        let bytes = prost::Message::encode_to_vec(&job);
        let decoded = AcquiredJob::decode(bytes.as_slice()).expect("decode");
        assert!(matches!(
            decoded.r#type,
            Some(acquired_job::Type::TemplateImport(_))
        ));
        assert_eq!(decoded.user_name, "alice");
    }
}
