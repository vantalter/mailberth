# Operations

Use a disposable local development directory. Do not change DNS or firewall
rules. No instance or provider account has been verified.

Before a pilot, check inbound TCP 25 from a controlled external network.
[Oracle's egress restriction](https://docs.oracle.com/en-us/iaas/releasenotes/changes/f7e95770-9844-43db-916c-6ccbaf2cfe24/index.htm)
does not establish ingress reachability. From the VPS check the configured
relay certificate chain and hostname, TLS negotiation and authorized login
without sending. Record date, endpoints, result and redacted diagnostics.

[Brevo's settings](https://developers.brevo.com/docs/smtp-integration) specify
encrypted port 465. Require implicit TLS there or independently verify
mandatory STARTTLS before selecting another port. Refuse downgrade.
[Brevo's use cases](https://help.brevo.com/hc/en-us/articles/7924148470546-How-can-I-send-transactional-emails-with-Brevo)
cover transactional sending via clients. Obtain account-specific approval
for intended correspondence, verify domains and check actual plan limits.
Keep MX unchanged until all gates pass.
