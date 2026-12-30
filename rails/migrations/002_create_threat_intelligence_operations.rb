# frozen_string_literal: true

class CreateThreatIntelligenceOperations < ActiveRecord::Migration[7.1]
  def change
    create_table :ti_cases do |t|
      t.string :organization, :kind, :uid, :status, :priority, null: false
      t.references :indicator, null: false, foreign_key: { to_table: :ti_indicators }
      t.string :owner
      t.datetime :due_at, :escalated_at
      t.integer :occurrences, null: false, default: 0
      t.integer :lock_version, null: false, default: 0
      t.timestamps
      t.index [:organization, :kind, :indicator_id], unique: true
      t.index [:organization, :kind, :updated_at]
    end
    create_table :ti_notes do |t|
      t.string :organization, :actor, null: false
      t.text :body, null: false
      t.references :case, null: false, foreign_key: { to_table: :ti_cases, on_delete: :cascade }
      t.timestamps
    end
  end
end
