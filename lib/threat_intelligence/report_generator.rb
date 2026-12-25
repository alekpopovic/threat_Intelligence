# frozen_string_literal: true

module ThreatIntelligence
  class ReportGenerator
    FORMATS = %w[json jsonl csv yaml html stix].freeze

    def generate(analysis_result, format: :json)
      rows = analysis_result.is_a?(Array) ? analysis_result : [analysis_result]
      case format.to_s
      when "jsonl" then return rows.map(&:to_json).join("\n")
      when "csv" then return csv(rows)
      when "stix" then return stix(rows)
      when "yaml" then return YAML.dump(JSON.parse(generate(analysis_result)))
      when "html"
        body = ERB::Util.html_escape(generate(analysis_result))
        return "<!doctype html><meta charset=utf-8><title>Threat Intelligence</title><h1>Threat Intelligence</h1><pre>#{body}</pre>"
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

    def generate_single_report(result)
      report = {
        generated_at: Time.now.iso8601,
        summary: generate_summary(result),
        details: result,
        recommendations: generate_recommendations(result),
      }

      format_report(report)
    end

    def generate_bulk_report(results)
      format_report({
        generated_at: Time.now.iso8601,
        total_analyzed: results.size,
        summary: {
          critical: count_by_risk(results, "critical"),
          high: count_by_risk(results, "high"),
          medium: count_by_risk(results, "medium"),
          low: count_by_risk(results, "low"),
          unknown: results.count { |item| !item[:error] && [nil, "unknown"].include?(item.dig(:reputation, :risk_level)) },
          errors: results.count { |item| item[:error] },
        },
        results: results,
      })
    end

    private

    def csv(rows)
      CSV.generate do |out|
        fields = [:target, :status, :risk_level, :reputation_score, :confidence, :message]
        out << fields
        rows.each do |row|
          out << generate_summary(row).values_at(*fields).map do |cell|
            cell.is_a?(String) && cell.match?(/\A\s*[=+@-]/) ? "'#{cell}" : cell
          end
        end
      end
    end

    def stix(rows)
      objects = rows.filter_map do |row|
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
        properties.merge(type: type, spec_version: "2.1", id: "#{type}--#{SecureRandom.uuid}")
      end
      JSON.pretty_generate(type: "bundle", id: "bundle--#{SecureRandom.uuid}", objects: objects)
    end

    def generate_summary(result)
      return { status: "error", message: result[:error] } if result[:error]

      risk_level = result.dig(:reputation, :risk_level) || "unknown"
      score = result.dig(:reputation, :overall_score)

      {
        risk_level: risk_level,
        status: result[:status],
        confidence: result.dig(:reputation, :confidence),
        conflicting_evidence: result.dig(:reputation, :conflicting_evidence),
        reputation_score: score,
        target: result[:url] || result[:domain] || result[:ip] || result[:hash] || result[:asn],
        threat_detected: threat_detected(result, risk_level),
      }
    end

    def threat_detected(result, level)
      return true if %w[critical high].include?(level)
      return if level == "unknown" || result.dig(:reputation, :conflicting_evidence)

      false
    end

    def generate_recommendations(result)
      return ["Review conflicting provider evidence"] if result.dig(:reputation, :conflicting_evidence)
      return [] if result[:error]

      risk_level = result.dig(:reputation, :risk_level)
      recommendations = []

      case risk_level
      when "critical"
        recommendations << "Review critical findings before blocking"
        recommendations << "Add to blocklist and monitor related infrastructure"
      when "high"
        recommendations << "ALERT: Suspicious activity detected - proceed with caution"
        recommendations << "Additional investigation recommended"
      when "medium"
        recommendations << "MONITOR: Elevated risk level - increased monitoring suggested"
      when "low"
        recommendations << "Low estimated risk. Review individual detections."
      end

      recommendations
    end

    def count_by_risk(results, risk_level)
      results.count { |r| r.dig(:reputation, :risk_level) == risk_level }
    end

    def format_report(report)
      JSON.pretty_generate(report)
    end
  end
end
