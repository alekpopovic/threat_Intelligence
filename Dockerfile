FROM ruby:3.4-slim
WORKDIR /opt/threat_intelligence
COPY ARCHITECTURE.md BENCHMARKS.md CONTRIBUTING.md ROADMAP.md ./
COPY threat_Intelligence.gemspec README.md README.sr.md LICENSE.txt SECURITY.md CHANGELOG.md CODE_OF_CONDUCT.md ./
COPY app/ app/
COPY rails/ rails/
COPY dashboard/ dashboard/
COPY config/routes.rb config/routes.rb
COPY lib/ lib/
COPY compat/ compat/
COPY sig/ sig/
COPY exe/ exe/
COPY examples/ examples/
RUN gem build threat_Intelligence.gemspec && gem install ./threat_Intelligence-*.gem --no-document
USER 65534:65534
ENTRYPOINT ["threat_intelligence"]
CMD ["--help"]
