//! Model-only gateway. The synthetic verification endpoint is kept separate.
mod config;
pub mod coverage;
mod ingress;
pub mod notices;
pub use config::GatewayConfig;
pub(crate) use ingress::observe_fragment;
pub mod recipe;
mod runtime;
mod serve;
pub use runtime::LocalGateway;
mod upstream;
