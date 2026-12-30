# frozen_string_literal: true

require "digest/sha1"

module ThreatIntelligence
  # Create documents from previously analyzed rows. No new lookups are issued.
  class ReportGenerator
    include HTMLReport

    # Accepted report format names.
    FORMATS = (%w[json jsonl csv yaml html stix markdown md pdf github] + EventExport::FORMATS).freeze

    # Include decision fields in CSV and JSONL without changing the default contract.
    def initialize(extended: false)
      @extended = extended
      @columns = extended ? CSV_FIELDS + DECISION_FIELDS : CSV_FIELDS
    end

    # Format one row or a batch. PDF requires the optional Prawn gem.
    # @param analysis_result [Result, Array<Result>] data to render
    # @return [String] text or binary PDF data
    def generate(analysis_result, format: :json)
      rows = analysis_result.is_a?(Array) ? analysis_result : [analysis_result]
      if EventExport::FORMATS.include?(format.to_s)
        buffer = String.new
        stream(rows, buffer, format: format)
        return buffer
      end
      case format.to_s
      when "jsonl" then return rows.map { |row| json_line(row) }.join("\n")
      when "csv" then return csv(rows)
      when "stix" then return stix(rows)
      when "yaml" then return YAML.dump(JSON.parse(generate(analysis_result)))
      when "github" then return github_summary(rows)
      when "md", "markdown" then return markdown(rows)
      when "pdf" then return pdf_report(rows)
      when "html" then return html_report(rows)
      when "json" then nil
      else raise ArgumentError, "Unsupported format"
      end

      case analysis_result
      when Hash
        generate_single_report(analysis_result)
      when Array
        generate_bulk_report(analysis_result)
      end
    end

    # Return JSON with details, a summary and recommendations.
    def generate_single_report(result)
      report = {
        schema_version: Result::SCHEMA_VERSION,
        generated_at: Time.now.iso8601,
        summary: generate_summary(result),
        details: result,
        recommendations: generate_recommendations(result),
      }

      format_report(report)
    end

    # Return a JSON document with totals and individual results.
    def generate_bulk_report(results)
      summary = empty_summary
      results.each { |row| count_row(summary, row) }
      format_report(schema_version: Result::SCHEMA_VERSION, generated_at: Time.now.iso8601, total_analyzed: results.size, summary: summary, results: results)
    end

    # Write ordered JSON, JSONL or CSV to an open stream. A failed write may leave partial output.
    def stream(rows, io, format:)
      if EventExport::FORMATS.include?(format.to_s)
        EventExport.new.stream(rows, io, format.to_s)
        return
      end
      case format.to_s
      when "csv"
        io << CSV.generate_line(@columns)
        rows.each { |row| io << CSV.generate_line(csv_row(row)) }
      when "json"
        summary = empty_summary
        count = 0
        io << '{"results":['
        rows.each do |row|
          io << "," if count.positive?
          io << row.to_json
          count_row(summary, row)
          count += 1
        end
        metadata = JSON.generate(schema_version: Result::SCHEMA_VERSION, generated_at: Time.now.iso8601, total_analyzed: count, summary: summary)
        io << "]," << metadata.delete_prefix("{") << "\n"
      when "jsonl"
        rows.each { |row| io.puts(json_line(row)) }
      else
        raise ArgumentError, "Unsupported stream format"
      end
    end

    private

    CSV_FIELDS = [:target, :status, :risk_level, :reputation_score, :confidence, :message].freeze

    def pdf_report(rows)
      require "prawn"
      pdf = Prawn::Document.new(page_size: "A4", margin: [48, 42, 56, 42])
      pdf.fill_color("173042")
      pdf.text("Threat Intelligence", size: 23, style: :bold)
      totals = empty_summary
      rows.each { |row| count_row(totals, row) }
      pdf.move_down(8)
      pdf.text(totals.map { |level, count| "#{level.capitalize} #{count}" }.join("   "), size: 10)
      rows.each_with_index do |row, i|
        pdf.start_new_page if pdf.cursor < 100
        summary = generate_summary(row)
        result = Result.new(row)
        pdf.move_down(15)
        pdf.stroke_color("B7C7D0")
        pdf.stroke_horizontal_rule
        pdf.move_down(8)
        target = summary[:target].to_s.encode("US-ASCII", undef: :replace, invalid: :replace)
        pdf.fill_color("00695E")
        pdf.text("#{i + 1}. #{target.empty? ? "Invalid input" : target}", size: 12, style: :bold)
        pdf.fill_color("173042")
        pdf.text("#{result.verdict}   |   Risk #{result.risk_level}   |   Confidence #{result.confidence}%   |   Review #{result.requires_review?}", size: 10)
        pdf.text(result.decision_reasons.join(", "), size: 9)
      end
      pdf.number_pages("<page> / <total>", at: [0, -20], align: :right, size: 9)
      pdf.render
    rescue LoadError
      raise ArgumentError, "PDF export requires prawn"
    end

    def github_summary(rows)
      totals = empty_summary
      rows.each { |row| count_row(totals, row) }
      review = rows.count { |row| Decision.new(row).requires_review? }
      lines = ["## Threat Intelligence", "", "**#{rows.size} analyzed** · #{review} for review", "",
               "| Risk | Count |", "| --- | ---: |"]
      totals.each { |level, count| lines << "| #{level.capitalize} | #{count} |" }
      lines.join("\n") + "\n"
    end

    def markdown(rows)
      lines = ["# Threat Intelligence", "", "| Target | Status | Risk | Verdict | Review | Confidence | Notes |",
               "|---|---|---|---|---|---|---|"]
      rows.each do |row|
        summary = generate_summary(row)
        notes = [summary[:message], *generate_recommendations(row)].compact.join(" ")
        cells = [summary[:target], summary[:status], summary[:risk_level], summary[:verdict],
                 summary[:requires_review], summary[:confidence], notes]
        fields = cells.map do |cell|
          cell.to_s.gsub(/[[:cntrl:]]/, " ").gsub(/[^[:alnum:] .-]/) { |char| "&##{char.ord};" }
        end
        lines << "| #{fields.join(" | ")} |"
      end
      lines.join("\n") + "\n"
    end

    def empty_summary
      %w[critical high medium low unknown errors].to_h { |key| [key, 0] }
    end

    def count_row(summary, row)
      level = row.dig(:reputation, :risk_level)
      bucket = if row[:error] || row[:status] == "failed"
        "errors"
      elsif %w[critical high medium low].include?(level)
        level
      else
        "unknown"
      end
      summary[bucket] += 1
    end

    DECISION_FIELDS = [:verdict, :requires_review, :decision_reasons, :classification_score, :indicators].freeze

    def decision_fields(row)
      generate_summary(row).slice(:verdict, :requires_review, :decision_reasons).merge(
        classification_score: row.dig(:classification, :risk_score), indicators: row.dig(:classification, :indicators) || [],
      )
    end

    def json_line(row)
      @extended ? row.merge(decision_fields(row)).to_json : row.to_json
    end

    def csv_row(row)
      summary = generate_summary(row)
      summary.merge!(decision_fields(row)) if @extended
      summary.values_at(*@columns).map do |cell|
        next JSON.generate(cell) if cell.is_a?(Array)

        cell.is_a?(String) && cell.match?(/\A\s*[=+@-]/) ? "'#{cell}" : cell
      end
    end

    def csv(rows)
      CSV.generate do |out|
        out << @columns
        rows.each { |row| out << csv_row(row) }
      end
    end

    # STIX 2.1 SCO namespace. Each supported observable has one contributing
    # property, with one algorithm for file hashes, so keys are already ordered.
    SCO_NAMESPACE = ["00abedb4aa42466c9c01fed23315a9b7"].pack("H*").freeze

    def observable_id(properties)
      bytes = Digest::SHA1.digest(SCO_NAMESPACE + JSON.generate(properties).b)
      bytes.setbyte(6, (bytes.getbyte(6).to_i & 0x0f) | 0x50)
      bytes.setbyte(8, (bytes.getbyte(8).to_i & 0x3f) | 0x80)
      bytes.unpack("H8H4H4H4H12").join("-")
    end

    def stix(rows)
      objects = rows.filter_map do |row|
        next if row[:url_redacted]

        type, properties = if row[:url]
          ["url", { value: row[:url] }]
        elsif row[:ip]
          [row[:ip].include?(":") ? "ipv6-addr" : "ipv4-addr", { value: row[:ip] }]
        elsif row[:domain]
          ["domain-name", { value: row[:domain] }]
        elsif row[:hash]
          algorithm = { 32 => "MD5", 40 => "SHA-1", 64 => "SHA-256" }.fetch(row[:hash].size)
          ["file", { hashes: { algorithm => row[:hash] } }]
        elsif row[:asn]
          ["autonomous-system", { number: row[:asn].to_i }]
        else
          next
        end
        properties.merge(type: type, spec_version: "2.1", id: "#{type}--#{observable_id(properties)}")
      end
      JSON.pretty_generate(type: "bundle", id: "bundle--#{SecureRandom.uuid}", objects: objects.uniq { |object| object[:id] })
    end

    def generate_summary(result)
      return { status: "error", message: result[:error], verdict: :unknown, requires_review: true, decision_reasons: Decision.new(result).reasons } if result[:error]

      decision = Decision.new(result)
      risk_level = result.dig(:reputation, :risk_level) || "unknown"
      score = result.dig(:reputation, :overall_score)

      {
        risk_level: risk_level,
        verdict: decision.verdict,
        requires_review: decision.requires_review?, decision_reasons: decision.reasons,
        status: result[:status],
        confidence: result.dig(:reputation, :confidence),
        conflicting_evidence: result.dig(:reputation, :conflicting_evidence),
        reputation_score: score,
        target: result[:url] || result[:domain] || result[:ip] || result[:hash] || result[:asn],
        threat_detected: decision.threat_detected,
      }
    end

    def generate_recommendations(result)
      return ["Already blocked by local policy"] if result[:policy] == "block"
      return ["Allowed by local policy without external verification"] if result[:policy] == "allow"

      return ["Review conflicting provider evidence"] if result.dig(:reputation, :conflicting_evidence)
      return [] if result[:error]

      decision = Decision.new(result)
      return ["Review the risk level, URL warnings and flagged rules before proceeding"] if decision.verdict == :suspicious
      return ["Insufficient evidence. Verify with additional sources"] if decision.verdict == :unknown

      risk_level = result.dig(:reputation, :risk_level)
      # @type var recommendations: Array[String]
      recommendations = []

      case risk_level
      when "critical"
        recommendations << "Review critical findings before blocking"
        recommendations << "Add to blocklist and monitor related infrastructure"
      when "high"
        recommendations << "ALERT: Suspicious activity detected - proceed with caution"
        recommendations << "Additional investigation recommended"
      when "low"
        recommendations << "Low estimated risk. Review individual detections."
      end

      recommendations
    end

    def format_report(report)
      JSON.pretty_generate(report)
    end
  end
end
