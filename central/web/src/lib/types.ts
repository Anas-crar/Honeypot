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
