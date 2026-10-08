import { connect } from "cloudflare:sockets";
import { createHandler } from "./relay.js";
import { requestGuardian } from "./transport.js";

export default { fetch: createHandler(request => requestGuardian(request, connect)) };
