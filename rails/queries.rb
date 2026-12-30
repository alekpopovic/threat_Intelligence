# frozen_string_literal: true

module ThreatIntelligence
  class RecordStore
    def overview(admin: false)
      result = {
        indicators: scope(Records::Indicator).group(:kind).count,
        lifecycle: scope(Records::Indicator).group(:state).count,
        cases: scope(Records::Case).group(:status).count,
        quality: quality,
        feeds: scope(Records::Feed).order(:name).limit(100).pluck(:name, :status, :active, :stale, :expired),
      }
      if admin
        result[:jobs] = scope(Records::Job).group(:status).count
        result[:audit] = scope(Records::AuditEvent).order(id: :desc).limit(50).pluck(:created_at, :action, :actor)
      end
      result
    end

    def page(filters)
      days = Integer(filters.fetch("days", 14))
      limit = Integer(filters.fetch("limit", 15))
      index = Integer(filters.fetch("page", 0))
      raise ArgumentError unless [0, 7, 14, 30].include?(days) && [6, 15, 100, 1000].include?(limit) && index.between?(0, 1_000_000)

      base = scope(Records::Analysis)
      base = base.where(day: (Time.now.utc.to_date - days + 1)..) if days.positive?
      rows = base
      rows = rows.where(review: true) if filters["review"] == true
      rows = rows.where(verdict: filters["verdict"].to_s) if filters["verdict"].present?
      term = filters["ti_search"].to_s.downcase.strip
      raise ArgumentError if term.bytesize > 512

      if term.present?
        escaped = ActiveRecord::Base.sanitize_sql_like(term, "!")
        matches = scope(Records::Indicator).where("LOWER(value) LIKE ? ESCAPE '!'", "%#{escaped}%")
        rows = rows.where(indicator_id: matches.select(:id))
      end
      direction = filters["direction"] == 1 ? :asc : :desc
      sorted = if filters["sort"] == "risk"
        rows.order(Arel.sql("CASE WHEN risk IS NULL THEN 1 ELSE 0 END")).order(risk: direction)
      else
        rows.order(observed_at: direction)
      end
      total = rows.count
      index = [index, [(total - 1).div(limit), 0].max].min
      results = sorted.order(id: :desc).limit(limit).offset(index * limit).pluck(:payload)
      result = { rows: results, total: total, page: index }
      return result if filters["summary"] == false

      totals = lambda do
        daily = base.group(:day, :verdict).count.map { |(date, verdict), n| [date.iso8601, verdict, n] }
        { daily: daily, reviews: base.where(review: true).count }
      end
      if defined?(Rails) && Rails.respond_to?(:cache) && Rails.cache
        key = ["ti-daily-v1", organization, Time.now.utc.to_date, days, base.maximum(:id)]
        result.merge!(Rails.cache.fetch(key, expires_in: 30) { totals.call })
      else
        result.merge!(totals.call)
      end
      if filters["providers"]
        evidence = scope(Records::Evidence).where(analysis_id: base.select(:id))
        result[:outcomes] = evidence.group(:name, :status).count.map { |(name, status), n| [name, status, n] }
      end
      result
    end

    def detail(uid)
      record = scope(Records::Analysis).find_by!(uid: uid)
      item = scope(Records::Indicator).find(record.indicator_id)
      timeline = scope(Records::Analysis).where(indicator_id: item.id).order(observed_at: :desc, id: :desc).limit(50)
      { observation: record.payload, state: item.state, indicator_id: item.id,
        history: timeline.pluck(:observed_at, :verdict, :risk),
        evidence: scope(Records::Evidence).where(analysis_id: record.id).pluck(:name, :status, :details),
        related: scope(Records::Indicator).where(host: item.host).where.not(id: item.id).limit(20).pluck(:value),
        audit: scope(Records::AuditEvent).where(subject: uid).order(id: :desc).limit(25).pluck(:created_at, :action, :actor) }
    end
  end
end
