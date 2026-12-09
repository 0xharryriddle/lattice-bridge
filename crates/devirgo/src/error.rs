//! Error types for the deVirgo proof system

use thiserror::Error;

/// Main error type for deVirgo operations
#[derive(Error, Debug)]
pub enum DeVirgoError {
    /// Field arithmetic errors
    #[error("Field error: {0}")]
    FieldError(String),

    /// Circuit construction errors
    #[error("Circuit error: {0}")]
    CircuitError(String),

    /// Proof generation errors
    #[error("Proof error: {0}")]
    ProofError(String),

    /// Verification errors
    #[error("Verification failed: {0}")]
    VerificationError(String),

    /// A terminal GKR opening disagrees with the explicit input wires.
    #[error("invalid GKR input opening {0}")]
    InvalidInputOpening(&'static str),

    /// The prototype has no proof-byte protocol binding this claim to its commitment.
    #[error("unsupported committed polynomial opening: {0}")]
    UnsupportedOpening(&'static str),

    /// FFT errors
    #[error("FFT error: {0}")]
    FFTError(String),

    /// Merkle tree errors
    #[error("Merkle tree error: {0}")]
    MerkleError(String),

    /// FRI commitment errors
    #[error("FRI error: {0}")]
    FRIError(String),

    /// Network/RPC errors for distributed proving
    #[error("Network error: {0}")]
    NetworkError(String),

    /// Worker communication errors
    #[error("Worker error: {0}")]
    WorkerError(String),

    /// Serialization errors
    #[error("Serialization error: {0}")]
    SerializationError(String),

    /// Invalid input errors
    #[error("Invalid input: {0}")]
    InvalidInput(String),

    /// Timeout errors
    #[error("Operation timed out: {0}")]
    Timeout(String),

    /// Internal errors (should not happen in normal operation)
    #[error("Internal error: {0}")]
    InternalError(String),

    /// Invalid state errors (operation called in wrong state)
    #[error("Invalid state: {0}")]
    InvalidState(String),

    /// Arithmetic errors (division by zero, etc.)
    #[error("Arithmetic error: {0}")]
    ArithmeticError(String),
}

/// Result type alias for deVirgo operations
pub type Result<T> = std::result::Result<T, DeVirgoError>;

impl From<std::io::Error> for DeVirgoError {
    fn from(err: std::io::Error) -> Self {
        DeVirgoError::NetworkError(err.to_string())
    }
}

impl From<bincode::Error> for DeVirgoError {
    fn from(err: bincode::Error) -> Self {
        DeVirgoError::SerializationError(err.to_string())
    }
}
