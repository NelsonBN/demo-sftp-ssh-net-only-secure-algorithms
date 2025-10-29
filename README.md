# Demo - sFTP with SSH.NET using only secure algorithms

How to generate SSH keys pairs

Run a docker image to generate key pairs
```bash
docker run -it --rm -v ${PWD}/keys:/keys ubuntu:latest /bin/bash
```

Install required packages and generate keys
```bash
apt-get update && apt-get install -y openssl openssh-client
```

Move to the mounted directory
```bash
cd /keys
```

Generate password and SSH key pair
```bash
openssl rand -base64 36 | tr -d '\n' > password.txt
ssh-keygen -t ed25519 -f key_ed25519 -C "Demo comment" -N "$(cat password.txt)"
```

Generate fingerprints
```bash
ssh-keygen -E sha256 -lf key_ed25519.pub >> fingerprint.txt
ssh-keygen -E sha256 -lf key_ed25519.pub | cut -d' ' -f2 > fingerprint.sha256
ssh-keygen -E md5 -lf key_ed25519.pub | cut -d' ' -f2 | cut -d: -f2- > fingerprint.md5
```

Encode keys in base64
```bash
base64 -w 0 key_ed25519 > key_ed25519.b64
base64 -w 0 key_ed25519.pub > key_ed25519.pub.b64
```

In one-liner:
```bash
docker run -t --rm -v ${PWD}/keys:/keys ubuntu:latest /bin/bash -c 'apt-get update && apt-get install -y openssl openssh-client && cd /keys && echo -n $(openssl rand -base64 36) > password.txt && ssh-keygen -t ed25519 -f key_ed25519 -C "Demo comment" -N "$(cat password.txt)" && ssh-keygen -E sha256 -lf key_ed25519.pub >> fingerprint.txt && ssh-keygen -E sha256 -lf key_ed25519.pub | cut -d" " -f2 > fingerprint.sha256 && ssh-keygen -E md5 -lf key_ed25519.pub | cut -d" " -f2 | cut -d: -f2- > fingerprint.md5 && base64 -w 0 key_ed25519 > key_ed25519.b64 && base64 -w 0 key_ed25519.pub > key_ed25519.pub.b64'
```


## Additional comments

Check the fingerprint from the remote server:

```bash
ssh-keyscan -p <port> <hostname> 2>/dev/null > server_host_key.pub
ssh-keygen -E md5 -lf server_host_key.pub
```

In one-liner:

```bash
ssh-keyscan -p <port> <hostname> 2>/dev/null | ssh-keygen -E md5 -lf /dev/stdin | awk '{print $2}' | cut -d: -f2-
```
