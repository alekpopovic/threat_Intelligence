# frozen_string_literal: true

module ThreatIntelligence
  module HTMLReport
    private

    def html_report(rows)
      totals = empty_summary
      rows.each { |row| count_row(totals, row) }
      cards = totals.map do |level, count|
        %(<div><b>#{level.capitalize}</b> #{count}<meter aria-label="#{level}" value="#{count}" max="#{[1, rows.size].max}"></meter></div>)
      end.join
      <<~HTML
        <!doctype html><html lang="en"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Threat Intelligence</title>
        <style>
        body{max-width:68rem;margin:2rem auto;padding:0 1rem;font:16px/1.5 system-ui;color:#173042;background:#f5f8fb}
        header{border-bottom:3px solid #007668}h1,h2{line-height:1.2;overflow-wrap:anywhere}
        section{display:grid;grid-template-columns:repeat(auto-fit,minmax(8rem,1fr));gap:1rem}
        section div,article{padding:1rem;border:1px solid #cad9e0;background:white;border-radius:8px;margin:1rem 0}
        meter,table{width:100%}table{border-collapse:collapse;table-layout:fixed}
        th,td{padding:.45rem;border-bottom:1px solid #cad9e0;text-align:left;overflow-wrap:anywhere}
        strong{color:#8d3200}p{overflow-wrap:anywhere}
        @media print{body{margin:0;background:white}article{break-inside:avoid}section{display:flex;flex-wrap:wrap}}
        </style></head><body><header><h1>Threat Intelligence</h1>
        <p>#{rows.size} results · #{Time.now.utc.iso8601}</p></header>
        <section aria-label="Risk distribution">#{cards}</section>
        #{rows.each_with_index.map { |row, i| html_result(row, i + 1) }.join}
        </body></html>
      HTML
    end

    def html_result(row, index)
      summary = generate_summary(row)
      result = Result.new(row)
      statuses = row.dig(:reputation, :provider_statuses) || {}
      scores = result.explanation.to_h { |entry| [entry[:provider], entry] }
      evidence = statuses.map do |name, state|
        detail = scores.fetch(name, {})
        cells = [name, state, detail[:reputation], detail[:contribution]]
        "<tr>#{cells.map { |cell| "<td>#{escape(cell || "—")}</td>" }.join}</tr>"
      end.join
      notes = [summary[:message], *result.indicators, *generate_recommendations(row)].compact
      <<~HTML
        <article><h2>#{index}. #{escape(summary[:target] || "Invalid input")}</h2>
        <p>#{escape(summary[:status])} · <strong>#{escape(result.verdict)}</strong> · Risk #{escape(result.risk_level)}
        #{result.requires_review? ? " · Review required" : ""}</p>
        <p>Confidence #{escape(result.confidence)}% · Coverage #{escape(result.coverage)}%</p>
        <table><thead><tr><th>Source</th><th>Status</th><th>Reputation</th><th>Contribution</th></tr></thead>
        <tbody>#{evidence}</tbody></table>
        #{notes.map { |note| "<p>#{escape(note)}</p>" }.join}</article>
      HTML
    end

    def escape(value)
      ERB::Util.html_escape(value.to_s)
    end
  end
end
