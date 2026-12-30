# frozen_string_literal: true

class CreateThreatIntelligenceApi < ActiveRecord::Migration[7.1]
  def change
    create_table :ti_tokens do |t|
      t.string :organization, :actor, :digest, null: false
      t.json :permissions, null: false
      t.datetime :expires_at, null: false
      t.datetime :revoked_at
      t.integer :minute, :used, null: false, default: 0
      t.index :digest, unique: true
    end
    create_table :ti_jobs do |t|
      t.string :organization, :actor, :uid, :status, null: false
      t.string :host, :analysis_id
      t.timestamps
      t.index [:organization, :uid], unique: true
    end
  end
end
