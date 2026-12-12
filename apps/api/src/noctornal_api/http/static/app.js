/* NocTORnal analyst console.
 *
 * No framework, build step or CDN: the shell is served under a strict `default-src 'self'` CSP,
 * so there is no inline script or style and nothing is written to `element.style`. Hue and state
 * travel as classes; what needs pixel control (the sociogram, the timeline strip) is a <canvas>.
 *
 * Sessions ride the API's cookie pair: `__Host-session` (HttpOnly, Secure, SameSite=Strict) and
 * a readable `__Host-csrf` that every unsafe method copies into `x-csrf-token`, the
 * double-submit `deps.session_token` demands. `POST /auth/login` answers 204 with no body, so
 * script here holds no token it could replay elsewhere; the live socket authenticates from the
 * cookie (`routers/live.py`) and the Lab download crosses to the sample origin on a one-shot
 * ticket. Sign-out deletes both cookies with the attributes they were set with (a `__Host-`
 * deletion without Secure is ignored); when the server refuses, `doLogout` keeps the app up
 * rather than show a sign-in that a reload would undo. A session restored without its readable
 * half is not shown (`startApp`): it could read but never write, nor sign out.
 *
 * The one token ever held in memory (`state.token`, never storage) is the `#token=` hand-off
 * from `scripts/bootstrap.py session` (see `adoptSessionFromFragment`). Where the browser refuses
 * the Secure pair it is the tab's session: `authHeaders` falls back to it, and the socket's
 * first frame carries it. It is never logged, never put in a URL by this page, and never
 * rendered.
 *
 * Every metric is measured against a projection, a named and parameterised view, whose
 * parameters stay on screen beside the canvas: without them a metric is not reproducible, and
 * so not evidence (docs/03).
 *
 * This file is the entry module and holds no logic of its own. The console is split by pane and
 * subsystem into ES modules under `js/`, served as static files with no build step: each module
 * imports what it uses and exports what other modules use. `js/core.js` holds the constants, the
 * shared `state` and the DOM helpers and imports nothing; the other modules call one another only
 * at run time, so their import cycles are harmless. What a module hooks into the case switch is
 * registered from here, once every module is loaded, in the order the modules are listed.
 */

import './js/core.js';
import './js/flights.js';
import './js/api.js';
import { registerFailures } from './js/failures.js';
import './js/signin.js';
import { registerCases } from './js/cases.js';
import './js/projection.js';
import { registerSociogram } from './js/sociogram.js';
import './js/sociogram_input.js';
import { registerEntities } from './js/entities.js';
import { registerEvidence } from './js/evidence.js';
import { registerSearch } from './js/search.js';
import { registerInspector } from './js/inspector.js';
import { registerCaseview } from './js/caseview.js';
import { registerClaims } from './js/claims.js';
import { registerCreate } from './js/create.js';
import { registerPalette } from './js/palette.js';
import './js/tour.js';
import { registerInbox } from './js/inbox.js';
import './js/comms.js';
import './js/wiring.js';
import { registerMerge } from './js/merge.js';
import './js/approvals.js';
import { registerTriage } from './js/triage.js';
import { registerAnalytics } from './js/analytics.js';
import { registerAnalyticsView } from './js/analytics_view.js';
import './js/shared.js';
import { registerIngest } from './js/ingest.js';
import { registerDeadletters } from './js/deadletters.js';
import './js/sources.js';
import './js/authorities.js';
import './js/telegram.js';
import { registerKeys } from './js/keys.js';
import './js/custody.js';
import './js/deliveries.js';
import './js/integrations.js';
import './js/providers.js';
import './js/lookups.js';
import './js/readiness.js';
import { registerRetention } from './js/retention.js';
import { registerGlass } from './js/glass.js';
import { registerAch } from './js/ach.js';
import { registerPgp } from './js/pgp.js';
import { registerReport } from './js/report.js';
import { registerDeception } from './js/deception.js';
import { registerCollected } from './js/collected.js';
import { registerAdmin } from './js/admin.js';
import './js/dual.js';
import './js/embeddings_admin.js';
import './js/dual_review.js';
import './js/egress.js';
import { registerShare } from './js/share.js';
import './js/ops.js';
import { registerSamples } from './js/samples.js';
import './js/sample_detail.js';
import './js/sample_triage.js';
import './js/rules.js';
import './js/yara_review.js';
import './js/detonation.js';
import './js/sample_send.js';
import './js/preserved_review.js';
import './js/screening.js';
import './js/sample_actions.js';
import './js/oversight.js';
import './js/sample_submit.js';
import './js/live.js';
import { boot } from './js/session.js';
import './js/firstrun.js';

registerFailures();
registerCases();
registerSociogram();
registerEntities();
registerEvidence();
registerSearch();
registerInspector();
registerCaseview();
registerClaims();
registerCreate();
registerPalette();
registerInbox();
registerMerge();
registerTriage();
registerAnalytics();
registerAnalyticsView();
registerIngest();
registerDeadletters();
registerKeys();
registerRetention();
registerGlass();
registerAch();
registerPgp();
registerReport();
registerDeception();
registerCollected();
registerAdmin();
registerShare();
registerSamples();
boot();
