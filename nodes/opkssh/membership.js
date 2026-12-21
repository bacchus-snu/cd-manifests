const clientId = 'wJSxEaUpPme4QmIlpcDQgqohzpX0ErbG';
const group = 'regular-members@bacchus.snucse.org';

exports.onExecutePostLogin = async (event, api) => {
  if (event.client.client_id !== clientId) return;

  const email = event.user.email?.toLowerCase();
  if (event.connection.name !== 'bacchus-workspace' ||
      event.connection.strategy !== 'google-apps' ||
      !event.user.email_verified || !email?.endsWith('@bacchus.snucse.org')) {
    return api.access.deny('A verified Bacchus Workspace account is required.');
  }

  const signal = AbortSignal.timeout(8000);
  try {
    const response = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      body: new URLSearchParams({
        grant_type: 'refresh_token',
        client_id: event.secrets.GOOGLE_CLIENT_ID,
        client_secret: event.secrets.GOOGLE_CLIENT_SECRET,
        refresh_token: event.secrets.GOOGLE_DIRECTORY_REFRESH_TOKEN,
      }),
      signal,
    });
    if (!response.ok) throw new Error('Directory authorization failed');
    const { access_token } = await response.json();
    if (!access_token) throw new Error('No Directory access token');

    const directory = async (path) => {
      const result = await fetch('https://admin.googleapis.com/admin/directory/v1/' + path, {
        headers: { Authorization: 'Bearer ' + access_token },
        signal,
      });
      if (!result.ok) throw new Error('Directory lookup failed');
      return result.json();
    };

    const member = encodeURIComponent(email);
    const [user, membership] = await Promise.all([
      directory('users/' + member + '?fields=primaryEmail,suspended,archived'),
      directory('groups/' + encodeURIComponent(group) + '/hasMember/' + member),
    ]);
    if (user.primaryEmail?.toLowerCase() !== email || user.suspended !== false ||
        user.archived === true || membership.isMember !== true) {
      return api.access.deny('An active Bacchus regular membership is required.');
    }
    api.idToken.setCustomClaim('https://bacchus.io/groups', [group]);
  } catch {
    return api.access.deny('Unable to verify Bacchus membership with Google Workspace.');
  }
};
