FROM ruby:3.4-slim
WORKDIR /opt/threat_intelligence
COPY threat_Intelligence.gemspec README.md LICENSE.txt SECURITY.md CHANGELOG.md CODE_OF_CONDUCT.md ./
COPY lib/ lib/
COPY compat/ compat/
COPY sig/ sig/
COPY exe/ exe/
COPY examples/ examples/
RUN gem build threat_Intelligence.gemspec && gem install ./threat_Intelligence-*.gem --no-document
USER 65534:65534
ENTRYPOINT ["threat_intelligence"]
CMD ["--help"]
