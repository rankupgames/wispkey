// A local revision receipt does not establish delivery to the other device.
export function automaticSyncView(sync) {
  if (!sync || sync.state === "disabled") return null;
  const labels = {
    prepared: "Waiting for device approval",
    pending: "Changes pending",
    offline: "Offline",
    locked: "Sync paused while locked",
    stale_policy: "Sync paused until access is verified",
    reconciliation_required: "Checking an unconfirmed transfer",
    revoked: "Device access revoked",
    conflict: sync.peer_conflict ? "Resolve the conflict on the other device" : "Resolve the conflict in the CLI",
    acknowledged: sync.peer_fresh ? "Both devices confirmed this revision" : "Waiting for the other device",
  };
  const locked = sync.state === "locked";
  const scope = !locked && sync.project && sync.partition ? sync.project + " / " + sync.partition : "";
  const date = new Date(sync.last_acknowledged_at);
  const revision = sync.acknowledged_revision;
  const receipt = !locked && sync.last_acknowledged_at && Number.isFinite(date.getTime()) && /^[a-f0-9-]{32,36}$/.test(revision)
    ? "Last receipt " + date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" }) + " · " + revision.slice(0, 8)
    : "";
  return {
    label: Object.prototype.hasOwnProperty.call(labels, sync.state) ? labels[sync.state] : "Sync status unavailable",
    warning: ["conflict", "offline", "stale_policy", "reconciliation_required", "revoked"].includes(sync.state),
    scope, receipt, revision: receipt ? revision : "",
    canStop: !locked && sync.enabled === true,
    canCancel: sync.state === "prepared" && sync.enabled === false,
  };
}
