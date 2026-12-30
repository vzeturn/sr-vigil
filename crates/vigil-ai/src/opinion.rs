use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::AiError;

const SCHEMA: &str = include_str!("../../../schemas/ai-verdict.schema.json");
const FIELDS: [&str; 5] = [
    "verdict",
    "confidence",
    "recommended_action",
    "reasons",
    "indicators",
];

/// A validated model verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Opinion {
    pub verdict: String,
    pub confidence: f64,
    pub recommended_action: String,
    pub reasons: Vec<String>,
    /// Optional in the schema, so a verdict without indicators must still deserialize.
    #[serde(default)]
    pub indicators: Vec<String>,
}

pub(crate) fn tool_schema() -> Value {
    let mut v: Value = serde_json::from_str(SCHEMA).unwrap_or(Value::Null);
    if let Some(o) = v.as_object_mut() {
        for k in ["$schema", "$id", "title"] {
            o.remove(k);
        }
    }
    v
}

/// Strip unknown fields, validate against the schema, and apply the indicator-subset rule
/// (`present` = signal ids really in the payload): unknown indicators are dropped and confidence
/// falls by 0.2.
///
/// # Errors
/// [`AiError::InvalidOutput`] on any schema deviation.
pub fn validate(input: &Value, present: &[String]) -> Result<Opinion, AiError> {
    let bad = |m: &str| AiError::InvalidOutput(m.to_string());
    let obj = input.as_object().ok_or_else(|| bad("not an object"))?;
    let stripped: serde_json::Map<String, Value> = obj
        .iter()
        .filter(|(k, _)| FIELDS.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let schema: Value = serde_json::from_str(SCHEMA).map_err(|_| bad("schema"))?;
    let validator = jsonschema::validator_for(&schema).map_err(|_| bad("schema"))?;
    let value = Value::Object(stripped);
    if let Some(e) = validator.iter_errors(&value).next() {
        return Err(AiError::InvalidOutput(
            e.to_string().chars().take(120).collect(),
        ));
    }
    let mut op: Opinion = serde_json::from_value(value).map_err(|_| bad("shape"))?;
    let before = op.indicators.len();
    op.indicators.retain(|i| present.contains(i));
    if op.indicators.len() != before {
        op.confidence = (op.confidence - 0.2).max(0.0);
    }
    Ok(op)
}
