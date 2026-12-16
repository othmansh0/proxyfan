// Real macOS (16 Dec 2026): `networksetup -setautoproxyurl <service> ''` prints
// this on stdout, exits 4 and changes neither the URL nor the flag. Every
// networksetup fake refuses an empty URL the same way.
export const EMPTY_PAC_URL_OUTPUT = '** Error: The parameters were not valid.\n';

export function emptyPacUrlError(service = 'Wi-Fi') {
  const cmd = `/usr/sbin/networksetup -setautoproxyurl ${service} `;
  return Object.assign(new Error(`Command failed: ${cmd}\n`), { code: 4, killed: false, signal: null, cmd, stdout: EMPTY_PAC_URL_OUTPUT, stderr: '' });
}

// Call before a fake applies `-setautoproxyurl`: throws when the URL is empty.
export function rejectEmptyPacUrl(command, value, service) {
  if (command === '-setautoproxyurl' && !value) throw emptyPacUrlError(service);
}
