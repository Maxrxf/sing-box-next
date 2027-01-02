export const FREE_DAILY_REQUESTS = 100000;
export const DEFAULT_BUDGET_PERCENT = 30;

export function validateBudgetPercent(value) {
  const percent = Number(value);
  if (!Number.isInteger(percent) || percent < 10 || percent > 90 || percent % 5 !== 0) {
    throw new Error("budget_percent must be an integer from 10 to 90 in steps of 5");
  }
  return percent;
}

export function quotaPreview(nodeCount, budgetPercent = DEFAULT_BUDGET_PERCENT) {
  const percent = validateBudgetPercent(budgetPercent);
  const nodes = Math.max(0, Math.floor(Number(nodeCount) || 0));
  const reportBudget = Math.floor((FREE_DAILY_REQUESTS * percent) / 100);
  const rawInterval = nodes === 0 ? 3 : Math.ceil((86400 * nodes) / reportBudget);
  const interval = Math.min(60, Math.max(3, rawInterval));
  const projectedDailyRequests = nodes === 0 ? 0 : Math.ceil((86400 * nodes) / interval);
  const capped = rawInterval > 60;
  const overBudget = projectedDailyRequests > reportBudget;
  return {
    free_daily_requests: FREE_DAILY_REQUESTS,
    budget_percent: percent,
    report_budget_daily_requests: reportBudget,
    node_count: nodes,
    raw_interval_seconds: rawInterval,
    base_interval_seconds: interval,
    projected_daily_requests: projectedDailyRequests,
    remaining_daily_requests: FREE_DAILY_REQUESTS - projectedDailyRequests,
    capped_at_60_seconds: capped,
    over_budget: overBudget,
    warning: capped
      ? "基础间隔已顶到 60 秒上限，预计上报请求仍超过所设预算；请提高预算比例、接受更长间隔或升级 Workers Paid。"
      : overBudget
        ? "预计上报请求超过所设预算。"
        : null,
  };
}
