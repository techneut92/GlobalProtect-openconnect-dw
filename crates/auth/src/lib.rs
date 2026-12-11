use anyhow::bail;
use gpapi::{
  gp_params::GpParams,
  portal::{Prelogin, prelogin},
};

#[cfg(feature = "browser-auth")]
mod browser;

#[cfg(feature = "browser-auth")]
pub use browser::*;

pub async fn auth_prelogin(server: &str, gp_params: &GpParams) -> anyhow::Result<String> {
  match prelogin(server, gp_params).await? {
    Prelogin::Saml(prelogin) => Ok(prelogin.saml_request().to_string()),
    Prelogin::Standard(_) => bail!("Received non-SAML prelogin response"),
  }
}
