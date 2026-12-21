//! HTTPS upstream access. Session runs connect first, then recheck authority and send.
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper::header::{HOST, HeaderValue};
use hyper::service::Service;
use hyper::{Request, Response, Uri};
use hyper_util::client::legacy::{
    Client,
    connect::{Connection, HttpConnector},
};
use hyper_util::rt::TokioExecutor;
use hyper_util::service::TowerToHyperService;

type Connector = hyper_rustls::HttpsConnector<HttpConnector>;
pub(super) type UpstreamError = Box<dyn std::error::Error + Send + Sync>;

pub(super) struct HttpsClient {
    pooled: Client<Connector, Full<Bytes>>,
    connector: Connector,
}

/// A ready upstream connection that has carried no request.
pub(super) enum RunConnection {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

impl HttpsClient {
    pub(super) fn new(connector: Connector) -> Self {
        Self {
            pooled: Client::builder(TokioExecutor::new()).build(connector.clone()),
            connector,
        }
    }

    pub(super) async fn request(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, UpstreamError> {
        Ok(self.pooled.request(request).await?)
    }

    pub(super) async fn connect(&self, uri: &Uri) -> Result<RunConnection, UpstreamError> {
        let io = TowerToHyperService::new(self.connector.clone())
            .call(uri.clone())
            .await?;
        if io.connected().is_negotiated_h2() {
            let (mut sender, connection) = http2::handshake(TokioExecutor::new(), io).await?;
            tokio::spawn(connection);
            sender.ready().await?;
            Ok(RunConnection::Http2(sender))
        } else {
            let (mut sender, connection) = http1::handshake(io).await?;
            tokio::spawn(connection);
            sender.ready().await?;
            Ok(RunConnection::Http1(sender))
        }
    }
}

impl RunConnection {
    /// Sends once. A lost response is never retried.
    pub(super) async fn send(
        self,
        mut request: Request<Full<Bytes>>,
    ) -> Result<Response<Incoming>, UpstreamError> {
        match self {
            Self::Http1(mut sender) => {
                let authority = request.uri().authority().ok_or("missing authority")?;
                let host = HeaderValue::from_str(authority.as_str())?;
                let path = request.uri().path_and_query().map_or("/", |p| p.as_str());
                let path: Uri = path.parse()?;
                request.headers_mut().insert(HOST, host);
                *request.uri_mut() = path;
                Ok(sender.send_request(request).await?)
            }
            Self::Http2(mut sender) => Ok(sender.send_request(request).await?),
        }
    }
}
