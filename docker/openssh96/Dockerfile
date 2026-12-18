FROM ubuntu:24.04@sha256:fe81560990fae86dc4743202b2cb4d3df98d0bcf949173cecef15ce1127ef852

RUN apt-get update \
	&& apt-get install -y --no-install-recommends openssh-server \
	&& rm -rf /var/lib/apt/lists/* \
	&& mkdir -p /run/sshd \
	&& useradd -m -s /bin/sh tester \
	&& echo 'tester:testpass' | chpasswd \
	&& ssh-keygen -A

EXPOSE 2224
CMD ["/usr/sbin/sshd", "-D", "-e", "-p", "2224", "-o", "LogLevel=DEBUG3", "-o", "UsePAM=no", "-o", "PasswordAuthentication=yes"]
