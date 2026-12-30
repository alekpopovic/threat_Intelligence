# frozen_string_literal: true

class CreateThreatIntelligenceFeeds < ActiveRecord::Migration[7.1]
  def change
    create_table :ti_feeds do |t|
      t.string :organization, :name, null: false
      t.string :version, :etag, :last_modified, :status
      t.integer :active, :expired, :stale
      t.timestamps
      t.index [:organization, :name], unique: true
    end
  end
end
