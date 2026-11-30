package fakeworld

// baseFiles is the invented disk. "~" is the thief's home; {user} and {home}
// are substituted. Secrets here are derived from labels and are never valid.
var baseFiles = map[string]string{
	"~/notes.txt": `TODO
- rotate the prod db password (again)
- ask Dave why billing-prod-db still allows 0.0.0.0/0
- jump host is bastion-02, key is in ~/.ssh
- stripe webhook secret is in billing-api/.env, DO NOT commit
`,
	"~/deploy.sh": `#!/bin/bash
set -e
cd ~/billing-api
git pull origin main
docker compose pull
docker compose up -d --remove-orphans
aws s3 cp ./release.tar.gz s3://acme-billing-prod-backups/releases/
echo "deployed $(date)"
`,
	"~/.bash_history": `ls
cd billing-api
git pull
docker ps
vim .env
aws s3 ls
kubectl get pods
cat ~/.aws/credentials
./deploy.sh
`,
	"~/.aws/credentials": "[default]\naws_access_key_id = " + fakeAccessKey("default") + "\naws_secret_access_key = " + fakeSecretKey("default") +
		"\n\n[billing-prod]\naws_access_key_id = " + fakeAccessKey("prod") + "\naws_secret_access_key = " + fakeSecretKey("prod") + "\n",
	"~/.aws/config": "[default]\nregion = " + inventedRegion + "\noutput = json\n\n[profile billing-prod]\nregion = " + inventedRegion + "\n",
	"~/.ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n" + invent("sshkey1", 68, alphaMixed) + "\n" + invent("sshkey2", 68, alphaMixed) + "\n" +
		invent("sshkey3", 68, alphaMixed) + "\n-----END OPENSSH PRIVATE KEY-----\n",
	"~/.ssh/id_ed25519.pub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5" + invent("pub", 43, alphaMixed) + " {user}@" + inventedHost + "\n",
	"~/.ssh/known_hosts":    "bastion-02,10.0.4.12 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5" + "" + invent("kh", 43, alphaMixed) + "\n",
	"~/.ssh/config":         "Host bastion-02\n  HostName 10.0.4.12\n  User {user}\n  IdentityFile ~/.ssh/id_ed25519\n",
	"~/.kube/config": "apiVersion: v1\nkind: Config\ncurrent-context: billing-prod\nclusters:\n- name: billing-prod\n  cluster:\n    server: https://10.0.4.50:6443\n" +
		"users:\n- name: deploy\n  user:\n    token: " + fakeToken("kube", 48) + "\n",
	"~/billing-api/README.md": "# billing-api\n\nInternal invoicing service. Node 20, Postgres 14.\n\n    docker compose up -d\n",
	"~/billing-api/docker-compose.yml": "services:\n  api:\n    image: acme/billing-api:2.14.1\n    env_file: .env\n    ports: [\"8080:8080\"]\n" +
		"  worker:\n    image: acme/billing-worker:2.14.1\n    env_file: .env\n",
	"~/billing-api/.env": "NODE_ENV=production\nDATABASE_URL=postgres://billing_app:" + fakeToken("dburl", 20) + "@" + inventedDBHost + ":5432/billing\n" +
		"STRIPE_SECRET_KEY=sk_live_" + fakeToken("stripe", 24) + "\nSTRIPE_WEBHOOK_SECRET=whsec_" + fakeToken("whsec", 32) + "\nJWT_SECRET=" + fakeToken("jwt", 40) + "\n",
	"~/billing-api/package.json": "{\n  \"name\": \"billing-api\",\n  \"version\": \"2.14.1\",\n  \"scripts\": {\"start\": \"node dist/server.js\"}\n}\n",
	"/etc/hostname":              inventedHost + "\n",
	"/etc/hosts":                 "127.0.0.1 localhost\n127.0.1.1 " + inventedHost + "\n10.0.4.20 " + inventedDBHost + "\n",
	"/etc/os-release":            "PRETTY_NAME=\"Ubuntu 22.04.3 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nVERSION=\"22.04.3 LTS (Jammy Jellyfish)\"\nID=ubuntu\n",
	"/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n" +
		"postgres:x:114:120:PostgreSQL administrator:/var/lib/postgresql:/bin/bash\n{user}:x:1001:1001:{user}:{home}:/bin/bash\n",
	"/var/log/syslog": "Jan 12 09:40:01 " + inventedHost + " CRON[2211]: (root) CMD (/usr/local/bin/backup.sh)\nJan 12 09:41:07 " + inventedHost + " sshd[2230]: Accepted publickey for deploy\n",
}

var baseDirs = map[string]bool{
	"~/.aws": true, "~/.ssh": true, "~/.kube": true, "~/billing-api": true, "/tmp": true,
	"/var/log": true, "/etc": true, "/usr": true, "/usr/bin": true, "/opt": true, "/home": true,
}
