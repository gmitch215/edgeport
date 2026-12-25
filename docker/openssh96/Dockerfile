FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

RUN apt-get update \
	&& apt-get install -y --no-install-recommends openssh-server \
	&& rm -rf /var/lib/apt/lists/* \
	&& mkdir -p /run/sshd \
	&& useradd -m -s /bin/sh tester \
	&& echo 'tester:testpass' | chpasswd \
	&& ssh-keygen -A

EXPOSE 2224
CMD ["/usr/sbin/sshd", "-D", "-e", "-p", "2224", "-o", "LogLevel=DEBUG3", "-o", "UsePAM=no", "-o", "PasswordAuthentication=yes"]
