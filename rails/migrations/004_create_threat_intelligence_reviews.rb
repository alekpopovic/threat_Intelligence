# frozen_string_literal: true

class CreateThreatIntelligenceReviews < ActiveRecord::Migration[7.1]
  def change
    create_table :ti_reviews do |t|
      t.string :organization, :actor, :label, null: false
      t.references :analysis, null: false, foreign_key: { to_table: :ti_analyses, on_delete: :cascade }
      t.timestamps
      t.index [:organization, :analysis_id], unique: true
    end
  end
end
