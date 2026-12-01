// Contract fixture input: one small script that yields every record kind.
const API = '/api/v1';
const token = localStorage.getItem('jwt');
fetch(API + '/users?page=1', { method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token }, body: JSON.stringify({ name: 'x' }) });
const GetUser = gql`query GetUser($id: ID!) { user(id: $id) { id name } }`;
fetch('/graphql', { method: 'POST', body: JSON.stringify({ query: GetUser, variables: { id: '123' } }) });
const ws = new WebSocket('wss://contract.test/socket', ['chat']);
ws.send(JSON.stringify({ type: 'subscribe', id: '1' }));
ws.addEventListener('message', onMessage);
const events = new EventSource('/events', { withCredentials: true });
events.addEventListener('deployment', onDeployment);
const routes = [
  { path: '/admin', component: Admin, meta: { requiresAuth: true, roles: ['admin'] }, beforeEnter: requireAdmin,
    children: [{ path: 'users', component: Users }] },
  { path: '/reports', loadChildren: () => import('./reports.routes.js'), canActivate: [AuthGuard] },
];
const settings = { exportPath: '/internal/export/csv' };
document.getElementById('out').innerHTML = location.hash;
location.href = location.search;
window.addEventListener('message', (event) => { render(event.data); });
//# sourceMappingURL=app.js.map
