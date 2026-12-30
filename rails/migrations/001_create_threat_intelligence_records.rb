# frozen_string_literal: true

class CreateThreatIntelligenceRecords < ActiveRecord::Migration[7.1]
  def change
    create_table :ti_indicators do |t|
      t.string :organization, :kind, :fingerprint, :host, null: false
      t.text :value, null: false
      t.string :state, null: false, default: "active"
      t.timestamps
      t.index [:organization, :fingerprint], unique: true
      t.index [:organization, :host]
    end
    create_table :ti_analyses do |t|
      t.string :organization, :uid, :verdict, null: false
      t.references :indicator, null: false, foreign_key: { to_table: :ti_indicators }
      t.boolean :review, null: false
      t.float :risk
      t.json :payload, null: false
      t.date :day, null: false
      t.datetime :observed_at, null: false
      t.index [:organization, :uid], unique: true
      t.index [:organization, :day, :verdict]
      t.index [:organization, :review, :observed_at]
      t.index [:organization, :observed_at]
      t.index [:organization, :indicator_id, :observed_at]
    end
    [:evidence, :detections].each do |name|
      create_table "ti_#{name}" do |t|
        t.string :organization, :name, :status, null: false
        t.references :analysis, null: false, foreign_key: { to_table: :ti_analyses, on_delete: :cascade }
        t.json :details, null: false
        t.index [:organization, :name, :status]
      end
    end
    create_table :ti_audit_events do |t|
      t.string :organization, :actor, :action, :subject, null: false
      t.datetime :created_at, null: false
      t.index [:organization, :subject, :created_at]
    end
  end
end
