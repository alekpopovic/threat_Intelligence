# frozen_string_literal: true

module ThreatIntelligence
  # Render standalone HTML with local search, filters and sorting.
  module HTMLReport
    private

    def html_report(rows)
      totals = empty_summary
      rows.each { |row| count_row(totals, row) }
      cards = totals.map do |level, count|
        %(<div><b>#{level.capitalize}</b> #{count}<meter aria-label="#{level}" value="#{count}" max="#{[1, rows.size].max}"></meter></div>)
      end.join
      levels = totals.keys
      width = [rows.size, 1].max
      chart = levels.map.with_index do |level, i|
        percent = (100.0 * totals.fetch(level) / width).round(1)
        %(<text x="0" y="#{23 * i + 16}">#{level} #{percent}%</text><rect x="156" y="#{23 * i + 3}" width="#{percent * 4}" height="14" fill="#007668"/>)
      end.join
      filters = levels.map do |level|
        %(<input type="radio" name="risk" id="show-#{level}"><label for="show-#{level}">#{level.capitalize}</label>)
      end.join
      rules = levels.map { |level| "#show-#{level}:checked ~ article:not([data-risk='#{level}']){display:none}" }.join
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
        svg{max-width:38rem;width:100%;display:block}label{padding:.5rem;cursor:pointer}input:checked + label{font-weight:bold}\n        @media screen{#{rules} #review:checked ~ article[data-review="false"]{display:none}}\n        .tools{display:flex;gap:1rem;flex-wrap:wrap;align-items:center;margin:1rem 0}
        .tools input,select{padding:.65rem;border:1px solid #708995;border-radius:6px;font:inherit;max-width:100%}
        @media screen{article[data-hidden="true"]{display:none}}
        @media print{label,input,.tools,h2.filters{display:none}body{margin:0;background:white}article{break-inside:avoid}section{display:flex;flex-wrap:wrap}}
        </style></head><body><header><h1>Threat Intelligence</h1>
        <p>#{rows.size} results · #{Time.now.utc.iso8601}</p></header>
        <section aria-label="Risk distribution">#{cards}</section>
        <svg role="img" aria-label="Risk percentages" viewBox="0 0 560 #{23 * levels.size}">#{chart}</svg>
        <h2 class="filters">Filter results</h2>
        <div class="tools" hidden style="display:none">
          <label>Search <input type="search" id="search" autocomplete="off"></label>
          <label>Order <select id="sort"><option value="original">Input order</option><option value="risk">Highest risk</option>
          <option value="target">Target A–Z</option><option value="confidence">Highest confidence</option></select></label>
          <output aria-live="polite"></output>
        </div>
        <input type="checkbox" id="review"><label for="review">Review only</label>
        <input type="radio" name="risk" id="show-all" checked><label for="show-all">All</label>#{filters}
        #{rows.each_with_index.map { |row, i| html_result(row, i + 1) }.join}
        <script>
        (() => {
          const tools = document.querySelector('.tools');
          const search = document.getElementById('search');
          const order = document.getElementById('sort');
          const items = Array.from(document.querySelectorAll('article'), (node, i) => ({
            node, i, target: node.querySelector('h2').textContent.replace(/^[0-9]+[.] /, ''),
            text: node.textContent.toLowerCase()
          }));
          const update = () => {
            const pattern = search.value.toLowerCase();
            for (const item of items) {
              item.node.dataset.hidden = String(!item.text.includes(pattern));
            }
            const count = items.filter(item => item.node.getClientRects().length).length;
            tools.querySelector('output').textContent = count + ' of ' + items.length;
          };
          order.addEventListener('change', () => {
            const field = order.value;
            const sorted = items.slice().sort((a, b) => {
              if (field === 'target') return a.target.localeCompare(b.target) || a.i - b.i;
              if (field === 'original') return a.i - b.i;
              const key = field === 'risk' ? 'score' : 'confidence';
              return Number(b.node.dataset[key]) - Number(a.node.dataset[key]) || a.i - b.i;
            });
            const fragment = document.createDocumentFragment();
            sorted.forEach(item => fragment.append(item.node));
            document.body.append(fragment);
          });
          document.addEventListener('input', update);
          tools.hidden = false;
          tools.style.display = '';
          update();
        })();
        </script>
        </body></html>
      HTML
    end

    def html_result(row, index)
      summary = generate_summary(row)
      result = Result.new(row)
      statuses = row.dig(:reputation, :provider_statuses) || {}
      scores = result.explanation.to_h { |entry| [entry[:provider], entry] }
      evidence = statuses.map do |name, state|
        detail = scores.fetch(name, Hash.new)
        cells = [name, state, detail[:reputation], detail[:contribution]]
        "<tr>#{cells.map { |cell| "<td>#{escape(cell || "—")}</td>" }.join}</tr>"
      end.join
      notes = [summary[:message], *result.indicators, *generate_recommendations(row)].compact
      <<~HTML
        <article data-score="#{escape(result.risk_score || -1)}" data-confidence="#{escape(result.confidence)}" data-risk="#{escape(row[:error] || row[:status] == "failed" ? "errors" : result.risk_level)}" data-review="#{result.requires_review?}"><h2>#{index}. #{escape(summary[:target] || "Invalid input")}</h2>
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
