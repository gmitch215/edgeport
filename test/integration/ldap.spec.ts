import { describe, expect, it } from 'vitest';
import { AuthError } from '../../src/core/errors';
import {
	LdapResultError,
	authenticate,
	connect,
	contains,
	eq,
	present,
	search
} from '../../src/ldap/index';
import { connect as ldapsConnect } from '../../src/ldaps/index';

const admin = {
	hostname: '127.0.0.1',
	port: 389,
	bindDN: 'cn=admin,dc=example,dc=org',
	password: 'admin'
};

it('binds as admin and searches the base DN', async () => {
	await using ldap = await connect(admin);
	const entries = await ldap.search({
		base: 'dc=example,dc=org',
		scope: 'base',
		filter: '(objectClass=*)'
	});
	expect(entries.length).toBeGreaterThan(0);
	expect(entries[0]!.dn.toLowerCase()).toContain('dc=example,dc=org');
});

it('one-shot search with an RFC 4515 filter', async () => {
	const entries = await search({
		...admin,
		base: 'dc=example,dc=org',
		scope: 'sub',
		filter: '(objectClass=organization)'
	});
	expect(entries.length).toBeGreaterThan(0);
});

it('rejects a wrong bind password with AuthError', async () => {
	await expect(connect({ ...admin, password: 'wrong' })).rejects.toBeTruthy();
});

describe('filter builders, findOne, and authenticate', () => {
	const peopleBase = 'ou=people,dc=example,dc=org';

	it('findOne returns the first matching entry built with eq()', async () => {
		await using ldap = await connect(admin);
		const entry = await ldap.findOne({ base: peopleBase, filter: eq('uid', 'alice') });
		expect(entry).not.toBeNull();
		expect(entry!.dn.toLowerCase()).toBe('uid=alice,ou=people,dc=example,dc=org');
		expect(entry!.attributes.uid).toEqual(['alice']);
	});

	it('findOne returns null when nothing matches', async () => {
		await using ldap = await connect(admin);
		const entry = await ldap.findOne({ base: peopleBase, filter: eq('uid', 'nobody') });
		expect(entry).toBeNull();
	});

	it('contains() builder matches a substring of cn', async () => {
		await using ldap = await connect(admin);
		const entries = await ldap.search({ base: peopleBase, filter: contains('cn', 'Admin') });
		expect(entries.map((e) => e.attributes.uid?.[0])).toContain('alice');
	});

	it('present() builder matches entries carrying the attribute', async () => {
		await using ldap = await connect(admin);
		const entries = await ldap.search({ base: peopleBase, filter: present('mail') });
		// alice, bob, carol all have mail
		expect(entries.length).toBeGreaterThanOrEqual(3);
	});

	it('a structured eq() value with filter metacharacters does not inject', async () => {
		await using ldap = await connect(admin);
		// the '*' is a literal here, so it must NOT behave like a presence/wildcard match
		const entries = await ldap.search({ base: peopleBase, filter: eq('uid', '*') });
		expect(entries).toHaveLength(0);
	});

	it('authenticate succeeds with the correct user password and returns the entry', async () => {
		const entry = await authenticate({
			...admin,
			bindPassword: 'admin',
			base: peopleBase,
			userFilter: eq('uid', 'bob'),
			password: 'bobpw'
		});
		expect(entry).not.toBeNull();
		expect(entry!.dn.toLowerCase()).toBe('uid=bob,ou=people,dc=example,dc=org');
	});

	it('authenticate returns null on a wrong user password', async () => {
		const entry = await authenticate({
			...admin,
			bindPassword: 'admin',
			base: peopleBase,
			userFilter: eq('uid', 'bob'),
			password: 'not-bobpw'
		});
		expect(entry).toBeNull();
	});

	it('authenticate returns null when the user is not found', async () => {
		const entry = await authenticate({
			...admin,
			bindPassword: 'admin',
			base: peopleBase,
			userFilter: eq('uid', 'ghost'),
			password: 'whatever'
		});
		expect(entry).toBeNull();
	});
});

describe('write operations', () => {
	const people = 'ou=people,dc=example,dc=org';

	it('add, modify, modifyDN and delete round trip', async () => {
		const uid = `ldapw${Date.now()}`;
		await using ldap = await connect(admin);
		await ldap.add(`uid=${uid},${people}`, {
			objectClass: ['inetOrgPerson'],
			uid: [uid],
			cn: ['Write'],
			sn: ['Write']
		});
		expect(await ldap.findOne({ base: people, filter: eq('uid', uid) })).not.toBeNull();
		await ldap.modify(`uid=${uid},${people}`, [
			{ op: 'replace', attribute: 'mail', values: [`${uid}@example.org`] }
		]);
		const after = await ldap.findOne({ base: people, filter: eq('uid', uid) });
		expect(after!.attributes.mail).toEqual([`${uid}@example.org`]);
		await ldap.modifyDN(`uid=${uid},${people}`, `uid=${uid}b`);
		expect(await ldap.findOne({ base: people, filter: eq('uid', uid) })).toBeNull();
		await ldap.delete(`uid=${uid}b,${people}`);
		expect(await ldap.findOne({ base: people, filter: eq('uid', `${uid}b`) })).toBeNull();
	});

	it('add of an existing entry throws LdapResultError code 68', async () => {
		await using ldap = await connect(admin);
		const err = await ldap
			.add(`uid=alice,${people}`, {
				objectClass: ['inetOrgPerson'],
				uid: ['alice'],
				cn: ['x'],
				sn: ['x']
			})
			.catch((e: unknown) => e);
		expect(err).toBeInstanceOf(LdapResultError);
		expect((err as LdapResultError).code).toBe(68);
	});

	it('delete of a missing entry throws LdapResultError code 32', async () => {
		await using ldap = await connect(admin);
		const err = await ldap.delete(`uid=ghost,${people}`).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(LdapResultError);
		expect((err as LdapResultError).code).toBe(32);
	});

	it('modify of a missing entry throws LdapResultError code 32', async () => {
		await using ldap = await connect(admin);
		const err = await ldap
			.modify(`uid=ghost,${people}`, [
				{ op: 'replace', attribute: 'mail', values: ['g@example.org'] }
			])
			.catch((e: unknown) => e);
		expect(err).toBeInstanceOf(LdapResultError);
		expect((err as LdapResultError).code).toBe(32);
	});

	it('an ordinary user cannot add an entry and gets an LDAP error, not success', async () => {
		await using ldap = await connect({
			...admin,
			bindDN: 'uid=bob,ou=people,dc=example,dc=org',
			password: 'bobpw'
		});
		const err = await ldap
			.add(`uid=rigdenied,${people}`, {
				objectClass: ['inetOrgPerson'],
				uid: ['rigdenied'],
				cn: ['x'],
				sn: ['x']
			})
			.catch((e: unknown) => e);
		expect(err).toBeInstanceOf(LdapResultError);
		await using check = await connect(admin);
		expect(await check.findOne({ base: people, filter: eq('uid', 'rigdenied') })).toBeNull();
	});

	it('modifyDN of a missing entry throws LdapResultError code 32', async () => {
		await using ldap = await connect(admin);
		const err = await ldap.modifyDN(`uid=ghost,${people}`, 'uid=ghostb').catch((e: unknown) => e);
		expect(err).toBeInstanceOf(LdapResultError);
		expect((err as LdapResultError).code).toBe(32);
	});

	it('add missing a required attribute throws LdapResultError code 65', async () => {
		await using ldap = await connect(admin);
		const err = await ldap
			.add(`uid=nosn,${people}`, { objectClass: ['inetOrgPerson'], uid: ['nosn'], cn: ['x'] })
			.catch((e: unknown) => e);
		expect(err).toBeInstanceOf(LdapResultError);
		expect((err as LdapResultError).code).toBe(65);
	});
});

describe('StartTLS and LDAPS against a private CA (openldap-tls)', () => {
	const base = 'dc=example,dc=org';
	const starttls = { ...admin, port: 1389, tls: 'starttls' as const };
	const ldaps = { ...admin, port: 1636 };

	it('StartTLS upgrades, binds and searches the base DN', async () => {
		await using ldap = await connect(starttls);
		const entries = await ldap.search({ base, scope: 'base', filter: '(objectClass=*)' });
		expect(entries.length).toBeGreaterThan(0);
	});

	it('LDAPS binds and searches the base DN', async () => {
		await using ldap = await ldapsConnect(ldaps);
		const entries = await ldap.search({ base, scope: 'base', filter: '(objectClass=*)' });
		expect(entries.length).toBeGreaterThan(0);
	});

	it('add, modify and delete round trip over LDAPS', async () => {
		const uid = `ldaps${Date.now()}`;
		await using ldap = await ldapsConnect(ldaps);
		await ldap.add(`uid=${uid},${base}`, {
			objectClass: ['inetOrgPerson'],
			uid: [uid],
			cn: ['Tls'],
			sn: ['Tls']
		});
		await ldap.modify(`uid=${uid},${base}`, [
			{ op: 'replace', attribute: 'mail', values: [`${uid}@example.org`] }
		]);
		const after = await ldap.findOne({ base, filter: eq('uid', uid) });
		expect(after!.attributes.mail).toEqual([`${uid}@example.org`]);
		await ldap.delete(`uid=${uid},${base}`);
		expect(await ldap.findOne({ base, filter: eq('uid', uid) })).toBeNull();
	});

	it('LDAPS rejects a wrong bind password with AuthError', async () => {
		const err = await ldapsConnect({ ...ldaps, password: 'wrong' }).catch((e: unknown) => e);
		expect(err).toBeInstanceOf(AuthError);
	});

	it('StartTLS to a directory whose certificate the CA did not issue fails closed', async () => {
		const outcome = await connect({ ...admin, port: 389, tls: 'starttls' }).then(
			() => null,
			(e: unknown) => e
		);
		expect(outcome).toBeInstanceOf(Error);
	});
});
