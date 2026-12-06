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
}

export interface EngineStatusMap {
  rules: EngineState;
  ml: EngineState;
  anomaly: EngineState;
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
  stage: "recon" | "credentials" | "intrusion" | "manipulation" | string;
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
