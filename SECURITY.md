# Reporting a security issue

For a suspected vulnerability in CyberGuard, use **Security → Report a vulnerability** if available. Otherwise email the maintainer privately at naikwadesairaj@gmail.com with the subject **CyberGuard security report**.

Include the affected commit, installation method, observed impact and a minimal example using synthetic data. Omit credentials, session cookies, private network details and real reports. Keep sensitive details out of public issues and pull requests.

## Upgrading from an older configuration

Replace the previous example key with a fresh random value shared by all application processes. Restart the web app and workers together. Existing sessions will require a new login. If an old image or repository contained real credentials, rotate them before rebuilding. Excluding files from future builds does not remove them from existing images.
