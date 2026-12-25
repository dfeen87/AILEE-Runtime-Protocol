use thiserror::Error;

#[derive(Debug, Error)]
#[error("{code}: {detail}")]
pub struct VerifyError {
    pub code: String,
    pub detail: String,
}

impl VerifyError {
    pub fn new(code: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            detail: detail.into(),
        }
    }
}

pub type Result<T> = std::result::Result<T, VerifyError>;

pub fn need(cond: bool, code: &str, detail: impl Into<String>) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(VerifyError::new(code, detail))
    }
}
