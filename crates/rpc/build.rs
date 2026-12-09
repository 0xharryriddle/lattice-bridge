//! Build script for RPC crate
//!
//! Compiles the protobuf definitions using tonic-build (only for gRPC feature).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Only compile protobuf if gRPC feature is enabled
    #[cfg(feature = "grpc")]
    {
        // Tell Cargo to rerun this script if the proto file changes
        println!("cargo:rerun-if-changed=proto/devirgo.proto");

        // Configure tonic-build
        tonic_build::configure()
            // Generate server code
            .build_server(true)
            // Generate client code
            .build_client(true)
            // Enable optional features for better ergonomics
            .type_attribute(".", "#[derive(serde::Serialize, serde::Deserialize)]")
            // Compile the proto file
            .compile_protos(&["proto/devirgo.proto"], &["proto/"])?;
    }

    Ok(())
}
