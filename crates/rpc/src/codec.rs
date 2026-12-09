//! Serialization codec for distributed communication
//!
//! This module provides efficient serialization for large data structures
//! (polynomials, field elements) that need to be transmitted between
//! Master and Worker nodes.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────────┐
//! │   Rust Struct       │
//! │  (e.g., Polynomial) │
//! └──────────┬──────────┘
//!            │ serialize()
//!            ▼
//! ┌─────────────────────┐
//! │   Vec<u8>           │  ◄── Binary buffer
//! │   (bincode)         │
//! └──────────┬──────────┘
//!            │ into()
//!            ▼
//! ┌─────────────────────┐
//! │   Protobuf bytes    │  ◄── Sent over gRPC
//! │   field             │
//! └─────────────────────┘
//! ```

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use devirgo::{FieldElement, MultilinearPoly};

/// Errors during serialization/deserialization
#[derive(Error, Debug)]
pub enum CodecError {
    #[error("Serialization failed: {0}")]
    SerializationFailed(String),

    #[error("Deserialization failed: {0}")]
    DeserializationFailed(String),

    #[error("Invalid data format: {0}")]
    InvalidFormat(String),
}

pub type Result<T> = std::result::Result<T, CodecError>;

// ============================================================================
// Field Element Codec
// ============================================================================

/// Serializable wrapper for FieldElement (Mersenne-61)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SerializableFieldElement {
    /// Raw u64 value (must be < 2^61 - 1)
    pub value: u64,
}

impl From<FieldElement> for SerializableFieldElement {
    fn from(fe: FieldElement) -> Self {
        Self { value: fe.to_u64() }
    }
}

impl From<SerializableFieldElement> for FieldElement {
    fn from(sfe: SerializableFieldElement) -> Self {
        FieldElement::new(sfe.value)
    }
}

// ============================================================================
// Polynomial Codec
// ============================================================================

/// Serializable wrapper for multilinear polynomials
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct SerializablePolynomial {
    /// Number of variables
    pub num_vars: u32,
    /// Coefficients as raw u64 values
    pub coefficients: Vec<u64>,
}

impl From<&MultilinearPoly> for SerializablePolynomial {
    fn from(poly: &MultilinearPoly) -> Self {
        Self {
            num_vars: poly.num_vars as u32,
            coefficients: poly.evals.iter().map(|fe| fe.to_u64()).collect(),
        }
    }
}

impl From<SerializablePolynomial> for MultilinearPoly {
    fn from(sp: SerializablePolynomial) -> Self {
        let evals: Vec<FieldElement> = sp.coefficients.into_iter().map(FieldElement::new).collect();
        MultilinearPoly::new(sp.num_vars as usize, evals)
    }
}

// ============================================================================
// Batch Data for Worker Communication
// ============================================================================

/// Batch of field elements for efficient transmission
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FieldElementBatch {
    /// Raw values
    pub values: Vec<u64>,
}

impl FieldElementBatch {
    pub fn new(elements: &[FieldElement]) -> Self {
        Self {
            values: elements.iter().map(|fe| fe.to_u64()).collect(),
        }
    }

    pub fn to_field_elements(&self) -> Vec<FieldElement> {
        self.values.iter().map(|&v| FieldElement::new(v)).collect()
    }
}

/// Intermediate data passed between GKR layers
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct IntermediateLayerData {
    /// Layer index
    pub layer_index: u32,
    /// Partial sums from this shard
    pub partial_sums: Vec<u64>,
    /// Random challenges used
    pub challenges: Vec<u64>,
    /// Evaluation points
    pub eval_points: Vec<u64>,
}

/// Complete worker response data
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct WorkerIntermediateData {
    /// Worker shard ID
    pub shard_id: u32,
    /// Layer data
    pub layer_data: IntermediateLayerData,
    /// Polynomial evaluations at specific points
    pub poly_evals: Vec<u64>,
}

// ============================================================================
// Serialization Functions (using bincode)
// ============================================================================

/// Serialize a value to bytes using bincode
pub fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    bincode::serialize(value).map_err(|e| CodecError::SerializationFailed(e.to_string()))
}

/// Serialize to a Bytes buffer (for protobuf integration)
pub fn serialize_to_bytes<T: Serialize>(value: &T) -> Result<Bytes> {
    let vec = serialize(value)?;
    Ok(Bytes::from(vec))
}

/// Deserialize from bytes
pub fn deserialize<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    bincode::deserialize(bytes).map_err(|e| CodecError::DeserializationFailed(e.to_string()))
}

// ============================================================================
// Protobuf Conversion Helpers
// ============================================================================

/// Convert protobuf FieldElementBytes to FieldElement
pub fn field_from_proto(bytes: &[u8]) -> Result<FieldElement> {
    if bytes.len() != 8 {
        return Err(CodecError::InvalidFormat(format!(
            "Expected 8 bytes for field element, got {}",
            bytes.len()
        )));
    }
    let value = u64::from_le_bytes(bytes.try_into().unwrap());
    Ok(FieldElement::new(value))
}

/// Convert FieldElement to protobuf bytes
pub fn field_to_proto(fe: &FieldElement) -> Vec<u8> {
    fe.to_u64().to_le_bytes().to_vec()
}

/// Convert a batch of field elements to protobuf format
pub fn fields_to_proto(elements: &[FieldElement]) -> Vec<Vec<u8>> {
    elements.iter().map(field_to_proto).collect()
}

/// Convert protobuf batch to field elements
pub fn fields_from_proto(proto_fields: &[Vec<u8>]) -> Result<Vec<FieldElement>> {
    proto_fields.iter().map(|b| field_from_proto(b)).collect()
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_field_element_roundtrip() {
        let fe = FieldElement::new(12345678901234567);
        let sfe = SerializableFieldElement::from(fe);

        let bytes = serialize(&sfe).unwrap();
        let recovered: SerializableFieldElement = deserialize(&bytes).unwrap();

        assert_eq!(sfe.value, recovered.value);
        assert_eq!(fe, FieldElement::from(recovered));
    }

    #[test]
    fn test_polynomial_roundtrip() {
        let evals: Vec<FieldElement> = (0..8).map(|i| FieldElement::new(i * 1000)).collect();
        let poly = MultilinearPoly::new(3, evals);
        let sp = SerializablePolynomial::from(&poly);

        let bytes = serialize(&sp).unwrap();
        let recovered: SerializablePolynomial = deserialize(&bytes).unwrap();

        assert_eq!(sp.num_vars, recovered.num_vars);
        assert_eq!(sp.coefficients, recovered.coefficients);
    }

    #[test]
    fn test_field_batch_roundtrip() {
        let elements: Vec<FieldElement> = (0..100).map(|i| FieldElement::new(i * 7)).collect();
        let batch = FieldElementBatch::new(&elements);

        let bytes = serialize(&batch).unwrap();
        let recovered: FieldElementBatch = deserialize(&bytes).unwrap();

        assert_eq!(batch.values, recovered.values);
        assert_eq!(elements, recovered.to_field_elements());
    }

    #[test]
    fn test_proto_field_conversion() {
        let fe = FieldElement::new(999999999999);
        let proto_bytes = field_to_proto(&fe);
        let recovered = field_from_proto(&proto_bytes).unwrap();
        assert_eq!(fe, recovered);
    }

    #[test]
    fn test_intermediate_data_roundtrip() {
        let data = WorkerIntermediateData {
            shard_id: 3,
            layer_data: IntermediateLayerData {
                layer_index: 5,
                partial_sums: vec![100, 200, 300],
                challenges: vec![1, 2, 3, 4],
                eval_points: vec![10, 20],
            },
            poly_evals: vec![1000, 2000, 3000, 4000],
        };

        let bytes = serialize(&data).unwrap();
        let recovered: WorkerIntermediateData = deserialize(&bytes).unwrap();

        assert_eq!(data.shard_id, recovered.shard_id);
        assert_eq!(
            data.layer_data.layer_index,
            recovered.layer_data.layer_index
        );
        assert_eq!(data.poly_evals, recovered.poly_evals);
    }
}
