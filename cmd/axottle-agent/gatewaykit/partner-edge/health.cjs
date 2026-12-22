'use strict';

const http = require('node:http');
const net = require('node:net');

// Check the local edge cache and the page listener, never a user's URL.
function check(get = http.get, connect = net.connect) {
  return new Promise((resolve, reject) => {
    const req = get({
      host: '127.0.0.1',
      port: 3011,
      path: '/internal/franchise-edge-health',
      headers: { Host: 'axottle-domain-gate:3011' },
      agent: false,
    }, (res) => {
      res.resume();
      if (res.statusCode !== 204) return reject(new Error());
      const socket = connect({ host: 'page', port: 3010 });
      socket.once('error', reject);
      socket.once('connect', () => {
        socket.destroy();
        resolve();
      });
    });
    req.once('error', reject);
  });
}

if (require.main === module) {
  const timer = setTimeout(() => process.exit(1), 4000);
  check().then(() => clearTimeout(timer), () => process.exit(1));
}

module.exports = check;
