export interface Me { id: number; email: string; role: string; balance: number; totpEnabled: boolean }
export interface RiskReason { rule: string; points: number; description: string }
export interface Risk { score: number; decision: string; reasons: RiskReason[] }
export interface TransferRow {
  id: number; recipient: string; amount: string; status: string; riskScore: number | null; reasons: RiskReason[]; createdAt: string
}
