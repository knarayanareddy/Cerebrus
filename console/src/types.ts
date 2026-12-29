export type Role = "viewer" | "operator" | "approver" | "admin";

export type Doc = Record<string, any>;

export interface User {
  user_id: string;
  username: string;
  role: Role;
  tenant_id?: string;
  auth?: string;
}

export interface LoginResponse {
  token: string;
  token_type: string;
  expires_at?: string;
  user: User;
}

export interface Paged<T = Doc> {
  items: T[];
  total: number;
  limit?: number;
  offset?: number;
}

export interface GraphNode {
  id: string;
  type: string;
  label: string;
  data?: Doc;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: string;
}

export interface GraphResponse {
  engagement_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface StreamEvent {
  type: string;
  data: Doc;
}

export type Route =
  | { name: "dashboard" }
  | { name: "runs"; runId?: string }
  | { name: "findings"; findingId?: string }
  | { name: "approvals" }
  | { name: "graph" }
  | { name: "coverage" }
  | { name: "remediations" }
  | { name: "admin" };
