# Security

Report concerns privately to the maintainer at the address in the gemspec. Include the gem and Ruby versions, redacted reproduction steps and expected behavior. Do not post credentials, private indicators or production reports to GitHub issues.

Use offline mode for sensitive data. Configure allowed providers and internal namespaces explicitly. DNS queries can disclose hostnames. A DQS query includes a secret in the DNS name. Use a trusted resolver. Review URL paths, output files, shell history and job arguments before sharing them. Protect Redis and cached reports as sensitive data. Restrict custom providers and MISP endpoints to trusted services.

Review verdicts and source disagreements before taking automated actions. Local heuristics can misclassify legitimate URLs. A source outage, stale record or missing list entry cannot establish safety.
