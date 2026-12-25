<!--
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
-->

# Permguard Node.js SDK example

Build the SDK and install the example:

```bash
cd ../..
npm ci
npm run build
cd examples/cmd
npm install
```

Start a Permguard PDP, then run:

```bash
PERMGUARD_PDP_URL=grpc://localhost:7443 npm start
```

Use an `http://` URL to exercise the JSON binding with the same request.

Against a data plane that asks for a credential, name it by its identifier and give the credential in the environment, here a certificate:

```bash
PERMGUARD_PDP_URL=grpcs://dp-01.billing.acme.internal:7443 \
PERMGUARD_DATA_PLANE=permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01 \
PERMGUARD_PLATFORM_ENDPOINT=https://platform.acme.com:11443 \
PERMGUARD_CREDENTIAL_CERT=/etc/orders/permguard/orders.pem \
PERMGUARD_CREDENTIAL_KEY=/etc/orders/permguard/orders.key \
npm start
```

`PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, the SPIFFE Workload API, or `PERMGUARD_CREDENTIAL_JWT_FILE`, a JWT of an `oidc` Identity Source, take the certificate's place.
