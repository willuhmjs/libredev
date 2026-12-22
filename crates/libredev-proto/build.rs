fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rerun-if-changed=proto");
    let using_vendored_protoc = std::env::var_os("PROTOC").is_none();
    if using_vendored_protoc {
        let protoc = protoc_bin_vendored::protoc_bin_path()?;
        // SAFETY: this single-threaded build script sets PROTOC before prost
        // invokes it, and no other thread reads or mutates the environment.
        #[allow(unsafe_code)]
        unsafe {
            std::env::set_var("PROTOC", protoc);
        }
    }
    let mut includes = vec![std::path::PathBuf::from("proto")];
    if using_vendored_protoc {
        includes.push(protoc_bin_vendored::include_path()?);
    }
    let includes = includes
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    let protos = [
        "proto/libredev/provisioner/v1/provisioner_daemon.proto",
        "proto/libredev/provisioner/v1/provisioner.proto",
        "proto/libredev/mesh/v1/mesh.proto",
    ]
    .map(String::from);
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&protos, &includes)?;
    Ok(())
}
