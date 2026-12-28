// The owner computes effective access. The panel never infers a permission
// from a label, an encrypted copy, a connected account or another permission.
export const rights = {
  discover: "Show name and target",
  replicate: "Keep an encrypted copy",
  request: "Request access",
  use: "Use at this target",
};

export function permissionList(permissions) {
  return Object.keys(rights).filter(key => permissions?.[key] === true);
}

export function grantState(item) {
  const permissions = permissionList(item?.permissions);
  const discover = permissions.includes("discover");
  const use = permissions.includes("use");
  const request = permissions.includes("request");
  const replicated = item?.replicated === true;
  const restricted = item?.ring === "restricted";
  const critical = item?.ring === "critical";
  const supported = item?.ring === "routine" || restricted || critical;
  const target = discover && typeof item.target === "string" ? item.target : "";
  const login = item?.operation === "browser-fill";
  const status = item?.status;
  const verified = supported && typeof item?.replicated === "boolean" && replicated === permissions.includes("replicate")
    && (!critical || (!replicated && !login))
    && (login || item.operation === "https-get") && typeof item?.grant === "string" && !!item.grant;
  const available = verified && use
    && (restricted || critical ? request && status === "owner_confirmation_required" : status === "online_check_required");
  const canAsk = verified && !use && request && status === "owner_grant_required" && !!target;
  return {
    name: discover && item.name ? item.name : "Name hidden",
    target, login, grant: item?.grant, canAsk,
    local: replicated ? "Encrypted copy" : "No local copy",
    fill: available && login && !!target,
    status: !available ? canAsk ? "Owner grant required" : "Use denied"
      : critical ? "Owner runs each GET after approval. Status only."
      : restricted ? "Owner approval for each use" : "Online check for each use",
  };
}

function reviewLabel(review) {
  const device = review.scope.label;
  if (review.sequence) return `Approve one use of ${review.credential} on ${review.target} for ${device}`;
  return review.revision > 1 ? `Replace access for ${device}` : `Approve device ${device}`;
}

export function createDevices({ request, session, confirmItem }) {
  let devices = $state([]);
  let review = $state(null);
  let message = $state("");
  let notice = $state("");
  let needsEnrollment = $state(false);
  let current = true;
  let owner = $state(false);

  function cancelReview() {
    if (review) void request("trusted_devices", {review_id: review.review_id, cancel: true});
    review = null;
  }
  function clear() {
    current = false;
    devices = [];
    cancelReview();
    message = notice = "";
    needsEnrollment = false;
  }

  async function send(params, text = "", submit = () => request("trusted_devices", params)) {
    if (!current || session.busy) return false;
    const generation = session.generation;
    const ticket = session.begin();
    const action = params.command?.action;
    const held = params.review_id ? review : null;
    const loading = action === "list" || action === "status";
    if (loading) {
      owner = action === "list";
      devices = [];
      needsEnrollment = false;
    }
    message = notice = "";
    let reply;
    try {
      reply = await submit();
    } catch {
      reply = undefined;
    } finally {
      session.finish(ticket);
    }
    if (!current) return false;
    if (held) {
      if (reply?.ok === true) review = null;
      else cancelReview();
    }
    if (session.generation !== generation) return false;
    if (held && (reply === null ? held.review.expires <= Date.now() : reply?.error?.code === "device_review_expired")) {
      return load(owner, "Review expired. Check the request again.");
    }
    if (held && reply === null) return false;
    if (reply?.ok !== true) {
      devices = [];
      needsEnrollment = false;
      if (action === "status" && reply?.error?.code === "device enrollment required") {
        needsEnrollment = true;
        return true;
      }
      message = reply?.error?.message || "Could not verify device access. Refresh to check again.";
      return false;
    }
    const result = reply.result;
    if (result?.review_id && result?.review?.scope && result.review.expires > Date.now()) {
      review = result;
      return true;
    }
    if (action === "list" && Array.isArray(result?.devices)) devices = result.devices;
    else if ((action === "status" || action === "enroll") && result?.id && result?.scope) {
      devices = [result];
      needsEnrollment = false;
    } else if (action === "fill" && result?.request_id && result.status === "pending") {
      notice = "Approve the fill in your browser.";
      return true;
    } else if (action === "request" && result?.status === "requested") {
      notice = "Request sent. Refresh after the owner reviews it.";
      return true;
    } else if (!loading && (result?.ok === true || result?.local === "removed")) {
      return load(owner, text);
    } else {
      devices = [];
      needsEnrollment = false;
      message = "Device status unavailable. Refresh to check access.";
      return false;
    }
    notice = text;
    return true;
  }
  function load(isOwner = owner, notice = "") {
    return send({ command: { action: isOwner ? "list" : "status" } }, notice);
  }
  return {
    get items() { return devices; }, get owner() { return owner; },
    get review() { return review; }, get message() { return message; },
    get notice() { return notice; }, get needsEnrollment() { return needsEnrollment; },
    load, clear, cancelReview,
    act(command, text) { return send({command}, text); },
    confirm() {
      if (!current || !review || session.busy || review.review.expires <= Date.now()) return;
      const held = review;
      const generation = session.generation;
      const isCurrent = () => current && generation === session.generation &&
        review?.review_id === held.review_id && held.review.expires > Date.now();
      const params = { review_id: held.review_id };
      // The review stays held until the final reply, so a declined scan can use another factor.
      return send(params, "Approved.", () => confirmItem("trusted_devices", params, reviewLabel(held.review), isCurrent));
    },
  };
}
