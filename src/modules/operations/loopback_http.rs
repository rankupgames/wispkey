//! One fixed HTTP request to a service on the owner's own loopback interface.
//! The owner catalog supplies every part; the requester supplies only the name.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::core::relay::RelayHttpMethod;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpTarget {
    /// An IP literal. A host name such as `localhost` does not parse.
    address: IpAddr,
    port: u16,
    method: Method,
    path: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "UPPERCASE")]
enum Method {
    Get,
    Head,
    Post,
}

impl HttpTarget {
    /// The exact URL the owner reviews. It refuses any path that a URL parser
    /// would read differently, a query and a fragment.
    pub(super) fn url(&self) -> Result<url::Url, &'static str> {
        if !self.address.is_loopback() || self.port == 0 {
            return Err("HTTP target must be a loopback address and port");
        }
        let invalid = "invalid HTTP path";
        if self.path.len() > 255 || !self.path.starts_with('/') {
            return Err(invalid);
        }
        let authority = SocketAddr::new(self.address, self.port);
        let url =
            url::Url::parse(&format!("http://{authority}{}", self.path)).map_err(|_| invalid)?;
        if url.path() != self.path || url.query().is_some() || url.fragment().is_some() {
            return Err(invalid);
        }
        Ok(url)
    }

    pub(super) fn method(&self) -> RelayHttpMethod {
        match self.method {
            Method::Get => RelayHttpMethod::Get,
            Method::Head => RelayHttpMethod::Head,
            Method::Post => RelayHttpMethod::Post,
        }
    }

    /// Shows the port also when it is the HTTP default.
    pub(super) fn display(&self) -> String {
        format!(
            "{} http://{}{}",
            self.method().as_str(),
            SocketAddr::new(self.address, self.port),
            self.path
        )
    }
}
