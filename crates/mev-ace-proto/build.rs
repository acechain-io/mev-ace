//! Build script for `mev-ace-proto`.
//!
//! Compiles `proto/mev_ace.proto` into Rust modules emitted under
//! `OUT_DIR/mev_ace.v1.rs`. Uses the vendored `protoc` binary so that
//! consumers do not need a system-installed protobuf compiler.

fn main() {
    let protoc = protoc_bin_vendored::protoc_bin_path()
        .expect("vendored protoc binary should be available");
    std::env::set_var("PROTOC", protoc);

    println!("cargo:rerun-if-changed=proto/mev_ace.proto");
    prost_build::compile_protos(&["proto/mev_ace.proto"], &["proto/"])
        .expect("failed to compile MEV-ACE protobuf schemas");
}
