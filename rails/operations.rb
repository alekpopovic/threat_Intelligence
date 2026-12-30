# frozen_string_literal: true

module ThreatIntelligence
  module Records
    class Case < ActiveRecord::Base
      self.table_name = "ti_cases"
      KINDS = %w[alert incident investigation].freeze
      CLOSED = %w[resolved false_positive suppressed].freeze
      STATUSES = (%w[new acknowledged investigating] + CLOSED).freeze
      PRIORITIES = %w[low medium high critical].freeze
      belongs_to :indicator
      validates :kind, inclusion: { in: KINDS }
      validates :status, inclusion: { in: STATUSES }
      validates :priority, inclusion: { in: PRIORITIES }
      validates :owner, length: { maximum: 96 }
    end

    class Note < ActiveRecord::Base
      self.table_name = "ti_notes"
      validates :body, length: { in: 1..2000 }
    end
  end

  class RecordStore
    def cases(kind, page: 0, status: nil)
      raise ArgumentError unless Records::Case::KINDS.include?(kind) && page.between?(0, 1_000_000)

      records = scope(Records::Case).where(kind: kind)
      records = records.where(status: status) if status.present?
      records.order(updated_at: :desc, id: :desc).offset(page * 25).limit(25).includes(:indicator).map do |item|
        item.attributes.slice("id", "kind", "status", "priority", "owner", "due_at", "occurrences", "lock_version",
          "uid", "escalated_at").merge("target" => item.indicator.value)
      end
    end

    def case_detail(id)
      item = scope(Records::Case).find(id)
      { notes: scope(Records::Note).where(case_id: item.id).order(id: :desc).limit(50).pluck(:actor, :created_at, :body),
        events: scope(Records::AuditEvent).where(subject: "case-#{item.id}").order(id: :desc).limit(50).pluck(:actor, :created_at, :action) }
    end

    def update_case(id, attributes)
      item = scope(Records::Case).find(id)
      item.with_lock do
        raise ActiveRecord::StaleObjectError unless item.lock_version == attributes.fetch("lock_version")

        values = attributes.slice("status", "priority", "owner")
        raise ArgumentError unless values.values.all?(String)

        item.assign_attributes(values)
        if attributes.key?("due_at")
          deadline = attributes["due_at"]
          item.due_at = deadline.present? ? Time.iso8601(deadline) : nil
          item.escalated_at = nil if item.due_at_changed?
        end
        if (body = attributes["ti_note"]).present?
          raise ArgumentError unless body.is_a?(String)

          scope(Records::Note).create!(case_id: item.id, actor: actor, body: body.strip)
          audit("note.added", "case-#{item.id}")
        end
        if (kind = attributes["promote"]).present?
          raise ArgumentError unless %w[incident investigation].include?(kind)

          open_case(kind, item.indicator_id, item.uid, item.priority)
          item.status = "investigating"
        end
        item.updated_at = Time.now.utc
        item.save!
        audit("#{item.kind}.#{item.status}.#{item.priority}", "case-#{item.id}")
      end
      item
    end

    def escalate!(now: Time.now.utc)
      items = scope(Records::Case).where(due_at: ..now, escalated_at: nil).where.not(status: Records::Case::CLOSED)
      items.find_each do |item|
        item.with_lock do
          next unless items.exists?(id: item.id)

          item.update!(priority: "critical", escalated_at: now)
          audit("deadline.escalated", "case-#{item.id}")
        end
      end
    end

    private

    def open_case(kind, indicator_id, uid, priority)
      item = scope(Records::Case).find_or_create_by!(kind: kind, indicator_id: indicator_id) do |record|
        record.assign_attributes(uid: uid, status: "new", priority: priority)
      end
      item.with_lock do
        item.status = "new" if item.status == "resolved"
        item.update!(occurrences: item.occurrences + 1, uid: uid)
        audit("#{kind}.opened", "case-#{item.id}") if item.occurrences == 1
      end
      item
    end
  end
end
