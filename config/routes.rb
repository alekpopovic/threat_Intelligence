# frozen_string_literal: true

ThreatIntelligence::Engine.routes.draw do
  root "dashboard#index"
  get "insights", to: "dashboard#insights"
  get "activity", to: "dashboard#activity"
  post "cases", to: "dashboard#cases"
  post "change", to: "dashboard#change"
  post "query", to: "dashboard#query"
  post "analyze", to: "dashboard#analyze"
  get "style", to: "dashboard#style"
  get "script", to: "dashboard#script"
end
