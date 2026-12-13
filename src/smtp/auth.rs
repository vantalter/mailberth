use mail_auth::{
    AuthenticationResults, DnsCache, MessageAuthenticator, Parameters,
    dmarc::verify::DmarcParameters, headers::HeaderWriter,
    hickory_resolver::system_conf::read_system_conf, spf::verify::SpfParameters,
    stream::MessageStream,
};
use std::{net::IpAddr, time::Duration};

pub(super) fn resolver() -> Option<MessageAuthenticator> {
    let (config, mut options) = read_system_conf().ok()?;
    options.timeout = Duration::from_secs(2);
    options.attempts = 1;
    options.num_concurrent_reqs = 1;
    options.max_active_requests = 16;
    options.cache_size = 256;
    MessageAuthenticator::new(config, options).ok()
}

pub(super) struct Trace {
    pub peer: IpAddr,
    pub helo: String,
    pub from: String,
    pub protocol: &'static str,
}

impl Trace {
    pub async fn results(
        &self,
        host: &str,
        auth: Option<&MessageAuthenticator>,
        stream: MessageStream,
        cache: &impl DnsCache,
    ) -> String {
        let unavailable = || {
            format!(
                "Authentication-Results: {host}; spf=temperror; dkim=temperror; dmarc=temperror\r\n"
            )
        };
        let (Some(auth), Ok(streamed)) = (auth, stream.finish()) else {
            return unavailable();
        };
        let message = streamed.message();
        let spf_params = || {
            if self.from.is_empty() {
                SpfParameters::helo(self.peer, &self.helo, host)
            } else {
                SpfParameters::mail_from(self.peer, &self.helo, host, &self.from)
            }
        };
        let work = async {
            let spf = auth
                .verify_spf(Parameters::new(spf_params()).with_cache(cache))
                .await;
            let dkim = auth
                .verify_dkim(Parameters::new(&message).with_cache(cache))
                .await;
            let dmarc = auth
                .verify_dmarc(
                    Parameters::new(DmarcParameters::new(&message, &dkim, spf.domain(), &spf))
                        .with_cache(cache),
                )
                .await;
            AuthenticationResults::new(host)
                .with_spf_result(&spf, &spf_params())
                .with_dkim_results(&dkim, message.first_from_address())
                .with_dmarc_result(&dmarc)
                .to_header()
        };
        let Ok(header) = tokio::time::timeout(Duration::from_secs(8), work).await else {
            return unavailable();
        };
        // Never trust arbitrary data from a DNS record as a new header.
        if header.len() > 6144
            || !header.ends_with("\r\n")
            || header
                .split_terminator("\r\n")
                .enumerate()
                .any(|(i, line)| {
                    line.len() > 998
                        || (i > 0 && !line.starts_with([' ', '\t']))
                        || line.contains(['\r', '\n', '\0'])
                })
        {
            return unavailable();
        }
        header
    }
}
