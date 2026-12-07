export interface TrapEvent {
  schema_version?: string;
  event_id: string;
  event_time: string;
  received_time?: string;
  sensor_id: string;
  device_id: string;
  device_ip?: string;
  src_ip: string;
  src_port?: number;
  dst_port?: number;
  transport?: string;
  protocol: string;
  connection_id?: string;
  event_type: string;
  outcome: string;
  username?: string;
  password?: string;
  method?: string;
  path?: string;
  command?: string;
  user_agent?: string;
  details?: string;
}

export interface SensorOverrides {
  hostname?: string;
  serial?: string;
  credentials?: {
    username?: string;
    password?: string;
  };
}

export interface SensorInfo {
  sensor_id: string;
  arch: string;
  lab_ip: string;
  lab_mac?: string;
  desired_device: string | null;
  running_device: string | null;
  device_status: string;
  overrides?: SensorOverrides;
  memory_total_mb: number;
  memory_used_mb: number;
  last_seen: string;
  online: boolean;
}

export interface DeviceCatalogItem {
  id: string;
  name: string;
  vendor: string;
  model: string;
  services: { name: string; transport: string; port: number }[];
  requirements?: { arches?: string[]; min_memory_mb?: number };
}

export interface JoinCodeResult {
  sensor_id: string;
  code: string;
  expires_at: string;
  central_lab_ip: string;
  fingerprint: string;
  join_command: string;
}

export interface EngineState {
  ready: boolean;
  status: string;
  label: string;
  model_version?: string | null;
  trained_at?: string | null;
  training_label?: string | null;
}

export interface EvaluationClassMetric {
  precision: number;
  recall: number;
  f1: number;
  support: number;
}

export interface EvaluationReport {
  training_label: string;
  generated_at: string;
  data_source: string;
  ml_model_version: string;
  anomaly_model_version: string;
  data_counts: {
    total_runs: number;
    train_runs: number;
    test_runs: number;
    total_sessions: number;
    train_sessions: number;
    test_sessions: number;
    total_events: number;
    zero_run_leakage: boolean;
  };
  metrics: {
    accuracy: number;
    macro_f1: number;
    ml_false_positives_on_benign: number;
    ml_benign_fpr: number;
    anomaly_false_positives_on_benign: number;
    anomaly_benign_fpr: number;
    anomaly_attack_detection_rate: number;
    benign_test_count: number;
    attack_test_count: number;
    per_class: Record<string, EvaluationClassMetric>;
  };
  promotion: {
    promoted: boolean;
    reason: string;
  };
}

export interface EngineStatusMap {
  rules: EngineState;
  ml: EngineState;
  anomaly: EngineState;
  evaluation?: EvaluationReport | null;
}

export interface FeatureContribution {
  feature: string;
  label: string;
  value: number;
  contribution?: number;
  z_score?: number;
}

export interface DetectionRecord {
  detection_id: string;
  session_id: string;
  src_ip: string;
  session_status: string;
  rule_id: string;
  rule_name: string;
  description: string;
  severity: "low" | "medium" | "high" | "critical" | string;
  stage: "recon" | "credentials" | "intrusion" | "manipulation" | "unusual" | string;
  mitre_id: string;
  mitre_name: string;
  mitre_tactic: string;
  reason: string;
  devices: string[];
  protocols: string[];
  event_ids: string[];
  matched_event_count: number;
  first_seen?: string;
  last_seen?: string;
  detected_at: string;
  engines: string[];
  ml_confidence?: number;
  anomaly_score?: number;
  top_features?: FeatureContribution[];
}

export interface SessionSummary {
  session_id: string;
  src_ip: string;
  status: "open" | "closed" | string;
  first_seen: string;
  last_seen: string;
  duration_seconds: number;
  event_count: number;
  devices: string[];
  protocols: string[];
  sensors: string[];
  event_ids: string[];
  detection_count: number;
  highest_severity: string;
  attack_stage: string;
  engines_agreed: string[];
  mitre_ids: string[];
  rule_ids: string[];
  detections: DetectionRecord[];
  ml_prediction?: {
    predicted_stage: string;
    confidence: number;
    top_features: FeatureContribution[];
    model_version: string;
    training_label: string;
  } | null;
  anomaly?: {
    is_anomaly: boolean;
    anomaly_score: number;
    top_features: FeatureContribution[];
    model_version: string;
    training_label: string;
  } | null;
}

export interface SessionDetail {
  session: SessionSummary;
  events: TrapEvent[];
  detections: DetectionRecord[];
  decisions?: AdaptationDecision[];
  engines?: EngineStatusMap;
}

export interface ActiveAction {
  action_id: string;
  decision_id: string;
  sensor_id: string;
  device_id: string;
  src_ip: string;
  action: string;
  stage: string;
  area: string;
  created_at: string;
  expires_at: string;
  status: "pending" | "confirmed" | "unsupported" | string;
  confirmed_at: string | null;
}

export interface AdaptationChoice {
  action: string;
  baseline_score: number;
  estimated_score: number;
  sampled_score: number;
  live_updates: number;
}

export interface AdaptationDecision {
  decision_id: string;
  created_at: string;
  session_id: string;
  src_ip: string;
  context: string;
  stage: string;
  area: string;
  choices: AdaptationChoice[];
  chosen_action: string;
  exploring: boolean;
  demo_mode: boolean;
  target_sensors: string[];
  target_devices: string[];
  confirmed_sensors: Record<string, string>;
  unsupported_sensors: Record<string, string>;
  outcome: string;
  outcome_window_s: number;
  reward: number | null;
  score_before: number;
  score_after: number | null;
  score_updated: boolean;
  outcome_note?: string;
  reason: string;
}

export interface LearnedScoreRow {
  context: string;
  stage: string;
  area: string;
  action: string;
  baseline_source: string;
  baseline_score: number;
  current_score: number;
  live_updates: number;
  alpha: number;
  beta: number;
}

export interface ResetStatusRow {
  sensor_id: string;
  online: boolean;
  confirmed: boolean;
  confirmed_nonce: number;
}

export interface AdaptationOverview {
  demo_mode: boolean;
  outcome_window_seconds: number;
  reset_nonce: number;
  last_reset_at: string | null;
  reset_status: ResetStatusRow[];
  active_actions: ActiveAction[];
  decisions: AdaptationDecision[];
  scores: LearnedScoreRow[];
}
