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
            external_auth_providers: Vec::new(),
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

    #[test]
    fn app_declaration_roundtrips_every_launch_field() {
        // The full declared app surface (healthcheck, grouping, tooltip,
        // hidden state, and open_in) must survive the wire unchanged; the
        // projection lands these bytes on `workspace_apps` columns.
        let app = App {
            id: "0196e2c0-0000-7000-8000-00000000abcd".into(),
            display_name: "code-server".into(),
            slug: "code".into(),
            icon: "/icon/code.svg".into(),
            url: "http://127.0.0.1:4000/?folder=/home/coder".into(),
            command: String::new(),
            external: false,
            subdomain: true,
            share_level: "authenticated".into(),
            healthcheck_url: "http://127.0.0.1:4000/healthz".into(),
            healthcheck_interval_ms: 5_000,
            healthcheck_threshold: 3,
            healthcheck_headers: std::collections::HashMap::from_iter([(
                "Authorization".to_owned(),
                "Basic Zm9vOmJhcg==".to_owned(),
            )]),
            group: "editors".into(),
            order: 7,
            open_in: "slim_window".into(),
            hidden: true,
            tooltip: "Open code-server".into(),
        };
        let bytes = prost::Message::encode_to_vec(&app);
        let decoded = App::decode(bytes.as_slice()).expect("decode");
        assert_eq!(decoded.healthcheck_url, app.healthcheck_url);
        assert_eq!(decoded.healthcheck_interval_ms, 5_000);
        assert_eq!(decoded.healthcheck_threshold, 3);
        assert_eq!(decoded.healthcheck_headers, app.healthcheck_headers);
        assert_eq!(decoded.group, "editors");
        assert_eq!(decoded.order, 7);
        assert_eq!(decoded.open_in, "slim_window");
        assert!(decoded.hidden);
        assert_eq!(decoded.tooltip, "Open code-server");
    }

    #[test]
    fn app_without_declaration_fields_decodes_to_defaults() {
        // Wire compatibility with provisioners built before the launch
        // fields existed: every addition is additive and reads back empty.
        let app = App {
            id: "0196e2c0-0000-7000-8000-00000000abce".into(),
            slug: "terminal".into(),
            ..Default::default()
        };
        let bytes = prost::Message::encode_to_vec(&app);
        let decoded = App::decode(bytes.as_slice()).expect("decode");
        assert!(decoded.healthcheck_url.is_empty());
        assert_eq!(decoded.healthcheck_interval_ms, 0);
        assert!(decoded.healthcheck_headers.is_empty());
        assert!(decoded.group.is_empty());
        assert_eq!(decoded.order, 0);
        assert!(decoded.open_in.is_empty());
        assert!(!decoded.hidden);
        assert!(decoded.tooltip.is_empty());
    }
}
