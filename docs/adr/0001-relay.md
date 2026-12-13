# 0001 External SMTP relay only

Accepted. Domain owners choose an authenticated TLS profile. Never dial MX
or send outbound on port 25. This isolates delivery reputation and egress
restrictions but gives the relay access to outbound content. With no approved
profile, submission stays disabled. Hosted recipients never leave the store.
