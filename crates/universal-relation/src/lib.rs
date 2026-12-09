//! Universal Exact Relation module (M10 WS-5).
//! Enables heterogeneous batch aggregation of different proof types.
//! Status: Implementation in progress.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// A universal relation that can aggregate heterogeneous proofs
#[derive(Serialize, Deserialize)]
pub struct UniversalRelation {
    /// Registered relation types
    relations: HashMap<String, RelationType>,
    /// Batch aggregation configuration
    pub max_batch_size: usize,
    pub enable_cross_relation: bool,
    pub security_level: SecurityLevel,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum RelationType {
    Token,
    Exit,
    Message,
    Custom(String),
    /// Relation with specific security parameters
    CustomWithParams {
        name: String,
        security_params: SecurityParams,
    },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SecurityParams {
    pub max_nesting: u8,
    pub max_degree: u32,
    pub max_memory: u64, // in MB
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    Low,
    Medium,
    High,
}

impl UniversalRelation {
    pub fn new() -> Self {
        Self {
            relations: HashMap::new(),
            max_batch_size: 100,
            enable_cross_relation: true,
            security_level: SecurityLevel::Medium,
        }
    }

    /// Register a relation type for batch aggregation
    pub fn register_relation(&mut self, name: impl Into<String>, rel_type: RelationType) {
        self.relations.insert(name.into(), rel_type);
    }

    /// Aggregate a batch of heterogeneous proofs
    pub fn aggregate_batch(&self, proofs: Vec<Proof>) -> Result<AggregateProof> {
        if proofs.is_empty() {
            bail!("empty batch");
        }

        if proofs.len() > self.max_batch_size {
            bail!(
                "Batch size {} exceeds maximum {}",
                proofs.len(),
                self.max_batch_size
            );
        }

        // Validate each proof against its relation type
        for proof in &proofs {
            self.validate_proof(proof)?;
        }

        let relation_names: BTreeSet<String> = proofs.iter().map(|p| p.relation_name()).collect();
        if !self.enable_cross_relation && relation_names.len() > 1 {
            bail!(
                "cross-relation aggregation disabled; got relation set {:?}",
                relation_names
            );
        }

        // Group proofs by canonical relation type in deterministic order.
        let mut groups: BTreeMap<String, Vec<&Proof>> = BTreeMap::new();
        for proof in &proofs {
            groups.entry(proof.relation_name()).or_default().push(proof);
        }

        // Perform heterogeneous aggregation and bind every group into a batch digest.
        let mut aggregated_proofs = Vec::new();
        let mut batch_hasher = Sha256::new();
        batch_hasher.update(b"universal-relation:v1:batch");
        for (rel_type, group_proofs) in groups {
            let aggregated = self.aggregate_group(group_proofs, rel_type)?;
            batch_hasher.update(aggregated.relation_type.as_bytes());
            batch_hasher.update(aggregated.proof_count.to_le_bytes());
            batch_hasher.update(aggregated.total_size.to_le_bytes());
            batch_hasher.update(aggregated.aggregate_digest.as_bytes());
            aggregated_proofs.push(aggregated);
        }

        Ok(AggregateProof {
            proof_count: proofs.len(),
            relation_types: proofs.iter().map(|p| p.rel_type.clone()).collect(),
            aggregated_proofs,
            batch_digest: hex::encode(batch_hasher.finalize()),
        })
    }

    /// Validate a proof against its relation type
    fn validate_proof(&self, proof: &Proof) -> Result<()> {
        // Check proof size limits based on security level
        let max_size = match self.security_level {
            SecurityLevel::Low => 1024 * 1024,         // 1 MB
            SecurityLevel::Medium => 10 * 1024 * 1024, // 10 MB
            SecurityLevel::High => 100 * 1024 * 1024,  // 100 MB
        };

        if proof.data.len() as u64 > max_size {
            bail!("proof size exceeds limit");
        }

        self.validate_registration(proof)?;

        // Check proof structure based on relation type
        match &proof.rel_type {
            RelationType::Token => {
                // Token proofs must have at least 32 bytes of data
                if proof.data.len() < 32 {
                    bail!("token proof too short");
                }
            }
            RelationType::Exit => {
                // Exit proofs must have a specific structure
                if proof.data.len() < 16 {
                    bail!("exit proof too short");
                }
            }
            RelationType::Message => {
                // Message proofs can be any size but must be valid UTF-8
                if std::str::from_utf8(&proof.data).is_err() {
                    bail!("message proof not valid UTF-8");
                }
            }
            RelationType::Custom(_) => {
                // Custom proofs have no specific structure
            }
            RelationType::CustomWithParams {
                security_params, ..
            } => {
                let max_bytes = security_params.max_memory.saturating_mul(1024 * 1024);
                if proof.data.len() as u64 > max_bytes {
                    bail!(
                        "custom proof exceeds relation memory limit: {} > {} bytes",
                        proof.data.len(),
                        max_bytes
                    );
                }
                if proof.context_nesting() > security_params.max_nesting {
                    bail!(
                        "custom proof context nesting {} exceeds limit {}",
                        proof.context_nesting(),
                        security_params.max_nesting
                    );
                }
            }
        }

        Ok(())
    }

    fn validate_registration(&self, proof: &Proof) -> Result<()> {
        match &proof.rel_type {
            RelationType::Token | RelationType::Exit | RelationType::Message => Ok(()),
            RelationType::Custom(name) | RelationType::CustomWithParams { name, .. } => {
                match self.relations.get(name) {
                    Some(registered) if registered == &proof.rel_type => Ok(()),
                    Some(_) => bail!("relation '{}' registered with mismatched descriptor", name),
                    None => bail!("custom relation '{}' is not registered", name),
                }
            }
        }
    }

    /// Aggregate a group of proofs of the same relation type
    fn aggregate_group(
        &self,
        proofs: Vec<&Proof>,
        relation_type: String,
    ) -> Result<AggregatedProof> {
        let total_size: usize = proofs.iter().map(|p| p.data.len()).sum();
        let mut hasher = Sha256::new();
        hasher.update(b"universal-relation:v1:group");
        hasher.update(relation_type.as_bytes());
        for proof in &proofs {
            hasher.update(proof.relation_name().as_bytes());
            hasher.update((proof.data.len() as u64).to_le_bytes());
            hasher.update(&proof.data);
            if let Some(context) = &proof.context {
                hasher.update((context.len() as u64).to_le_bytes());
                hasher.update(context.as_bytes());
            } else {
                hasher.update(0u64.to_le_bytes());
            }
        }
        let aggregate_digest = hex::encode(hasher.finalize());

        Ok(AggregatedProof {
            relation_type,
            proof_count: proofs.len(),
            aggregated_data: format!("sha256:{aggregate_digest}"),
            aggregate_digest,
            total_size,
        })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Proof {
    pub rel_type: RelationType,
    pub data: Vec<u8>,
    pub context: Option<String>, // Additional context for the proof
}

impl Proof {
    pub fn relation_name(&self) -> String {
        match &self.rel_type {
            RelationType::Token => "token".to_string(),
            RelationType::Exit => "exit".to_string(),
            RelationType::Message => "message".to_string(),
            RelationType::Custom(name) => name.clone(),
            RelationType::CustomWithParams { name, .. } => name.clone(),
        }
    }

    fn context_nesting(&self) -> u8 {
        self.context
            .as_deref()
            .map(|context| {
                context
                    .matches('/')
                    .count()
                    .saturating_add(1)
                    .min(u8::MAX as usize) as u8
            })
            .unwrap_or(0)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AggregateProof {
    pub proof_count: usize,
    pub relation_types: Vec<RelationType>,
    pub aggregated_proofs: Vec<AggregatedProof>,
    pub batch_digest: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AggregatedProof {
    pub relation_type: String,
    pub proof_count: usize,
    pub aggregated_data: String,
    pub aggregate_digest: String,
    pub total_size: usize,
}

impl Default for UniversalRelation {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::Result;

    #[test]
    fn test_universal_relation_basic() -> Result<()> {
        let mut ur = UniversalRelation::new();
        ur.register_relation("token", RelationType::Token);
        ur.register_relation("exit", RelationType::Exit);

        assert_eq!(ur.relations.len(), 2);
        Ok(())
    }

    #[test]
    fn test_aggregate_batch() -> Result<()> {
        let ur = UniversalRelation::new();
        let proofs = vec![
            Proof {
                rel_type: RelationType::Token,
                data: vec![1; 32],
                context: Some("test token".to_string()),
            },
            Proof {
                rel_type: RelationType::Exit,
                data: vec![6; 16],
                context: Some("test exit".to_string()),
            },
            Proof {
                rel_type: RelationType::Message,
                data: "hello world".as_bytes().to_vec(),
                context: Some("test message".to_string()),
            },
        ];

        let result = ur.aggregate_batch(proofs);
        assert!(result.is_ok());
        let agg = result.unwrap();
        assert_eq!(agg.proof_count, 3);
        assert_eq!(agg.aggregated_proofs.len(), 3);
        assert_eq!(agg.batch_digest.len(), 64);
        assert!(agg
            .aggregated_proofs
            .iter()
            .all(|p| p.aggregate_digest.len() == 64));
        Ok(())
    }

    #[test]
    fn test_aggregate_batch_is_deterministic() -> Result<()> {
        let ur = UniversalRelation::new();
        let proofs = vec![
            Proof {
                rel_type: RelationType::Exit,
                data: vec![9; 16],
                context: Some("exit/a".to_string()),
            },
            Proof {
                rel_type: RelationType::Token,
                data: vec![7; 32],
                context: Some("token/a".to_string()),
            },
        ];

        let first = ur.aggregate_batch(proofs.clone())?;
        let second = ur.aggregate_batch(proofs)?;

        assert_eq!(first.batch_digest, second.batch_digest);
        assert_eq!(first.aggregated_proofs[0].relation_type, "exit");
        assert_eq!(first.aggregated_proofs[1].relation_type, "token");
        Ok(())
    }

    #[test]
    fn test_cross_relation_disabled_rejects_mixed_batch() {
        let mut ur = UniversalRelation::new();
        ur.enable_cross_relation = false;

        let err = ur
            .aggregate_batch(vec![
                Proof {
                    rel_type: RelationType::Token,
                    data: vec![1; 32],
                    context: None,
                },
                Proof {
                    rel_type: RelationType::Exit,
                    data: vec![2; 16],
                    context: None,
                },
            ])
            .unwrap_err();

        assert!(err
            .to_string()
            .contains("cross-relation aggregation disabled"));
    }

    #[test]
    fn test_custom_relation_must_be_registered_exactly() {
        let mut ur = UniversalRelation::new();
        let custom = RelationType::CustomWithParams {
            name: "receipt-v2".to_string(),
            security_params: SecurityParams {
                max_nesting: 2,
                max_degree: 1024,
                max_memory: 1,
            },
        };

        let proof = Proof {
            rel_type: custom.clone(),
            data: vec![3; 128],
            context: Some("root/leaf".to_string()),
        };
        assert!(ur.validate_proof(&proof).is_err());

        ur.register_relation("receipt-v2", custom);
        assert!(ur.validate_proof(&proof).is_ok());

        let too_nested = Proof {
            rel_type: proof.rel_type.clone(),
            data: vec![3; 128],
            context: Some("a/b/c".to_string()),
        };
        assert!(ur.validate_proof(&too_nested).is_err());
    }

    #[test]
    fn test_validate_proof() -> Result<()> {
        let ur = UniversalRelation::new();

        // Valid token proof
        let token_proof = Proof {
            rel_type: RelationType::Token,
            data: vec![0; 32],
            context: None,
        };
        assert!(ur.validate_proof(&token_proof).is_ok());

        // Invalid token proof (too short)
        let short_proof = Proof {
            rel_type: RelationType::Token,
            data: vec![0; 16],
            context: None,
        };
        assert!(ur.validate_proof(&short_proof).is_err());

        // Valid message proof (UTF-8)
        let message_proof = Proof {
            rel_type: RelationType::Message,
            data: "hello".as_bytes().to_vec(),
            context: None,
        };
        assert!(ur.validate_proof(&message_proof).is_ok());

        // Invalid message proof (not UTF-8)
        let invalid_message_proof = Proof {
            rel_type: RelationType::Message,
            data: vec![0xFF, 0xFF, 0xFF],
            context: None,
        };
        assert!(ur.validate_proof(&invalid_message_proof).is_err());

        Ok(())
    }

    #[test]
    fn test_security_limits() -> Result<()> {
        let mut ur = UniversalRelation::new();
        ur.security_level = SecurityLevel::High;

        // Proof that exceeds high security limit (100 MB)
        let large_proof = Proof {
            rel_type: RelationType::Token,
            data: vec![0; 200 * 1024 * 1024], // 200 MB
            context: None,
        };
        assert!(ur.validate_proof(&large_proof).is_err());

        Ok(())
    }
}
