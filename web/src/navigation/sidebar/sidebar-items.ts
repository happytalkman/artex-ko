import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  Bug,
  CalendarClock,
  ClipboardCheck,
  ClipboardList,
  Coins,
  FileUp,
  FolderOpen,
  FolderSync,
  GitCompareArrows,
  GitPullRequestArrow,
  Grid3x3,
  KeyRound,
  LayoutDashboard,
  LibraryBig,
  ListChecks,
  type LucideIcon,
  MessageSquare,
  Network,
  PackageSearch,
  Plug,
  Radar,
  Radio,
  Replace,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "功能",
    items: [
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "对话", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "任务", url: "/function/tasks", icon: Target },
      { id: "findings", title: "发现", url: "/function/findings", icon: Bug },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
      { id: "commands", title: "工具执行", url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: "LLM 录制", url: "/function/llm-records", icon: Radio },
      { id: "assets", title: "资产", url: "/function/assets", icon: Network },
      { id: "sync", title: "资产同步", url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 3,
    label: "扩展",
    items: [
      { id: "remediation", title: "修复看板", url: "/extension/remediation", icon: ListChecks },
      { id: "ci-gate", title: "CI 门禁", url: "/extension/ci-gate", icon: GitPullRequestArrow },
      { id: "sla", title: "修复期限", url: "/extension/sla", icon: CalendarClock },
      { id: "scan-import", title: "导入结果", url: "/extension/scan-import", icon: FileUp },
      { id: "scan-compare", title: "扫描对比", url: "/extension/scan-compare", icon: GitCompareArrows },
      { id: "cve-intel", title: "CVE 情报", url: "/extension/cve-intel", icon: Bug },
      { id: "standards", title: "标准映射", url: "/extension/standards", icon: Grid3x3 },
      { id: "guidance", title: "修复指南", url: "/extension/guidance", icon: LibraryBig },
      { id: "sbom", title: "SBOM 检查", url: "/extension/sbom", icon: PackageSearch },
      { id: "kev-watch", title: "KEV 监控", url: "/extension/kev-watch", icon: Radar },
      { id: "asset-changes", title: "资产变化", url: "/extension/asset-changes", icon: Replace },
      { id: "wstg", title: "WSTG 清单", url: "/extension/wstg", icon: ClipboardCheck },
      { id: "llm-cost", title: "LLM 费用", url: "/extension/llm-cost", icon: Coins },
      { id: "api-tokens", title: "API 令牌", url: "/extension/api-tokens", icon: KeyRound },
    ],
  },
  {
    id: 2,
    label: "系统",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "日志", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];
