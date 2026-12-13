"""Persist effective offline configuration binding; no in-place policy expansion."""
from sofia.domain import Digest
from sofia.application.errors import PersistenceError


def binding(config):
    rules = []
    for r in sorted(config.engine.projects,key=lambda x:str(x.project)):
        rules.append({'project':str(r.project),'version':r.version.value,
            'members':sorted([(str(m.actor),sorted(k.value for k in m.roles)) for m in r.members]),
            'paths':sorted([(p.prefix.value, sorted(k.value for k in p.kinds)) for p in r.paths]),
            'profiles':sorted([(p.kind.value,p.profile,p.digest.value,list(p.argv)) for p in r.profiles]),
            'limits':[getattr(r.max_limits,k) for k in ('timeout_seconds','memory_mib','cpu_percent','output_bytes','max_processes','disk_bytes')]})
    return Digest.canonical({'version':1,'offline_only':True,'service_uid':config.service_uid,
        'socket_group':config.socket_group,'state_dir':str(config.state_dir),'socket':str(config.socket),
        'peers':sorted((uid,str(a)) for uid,a in config.peers),'rules':rules,
        'projects':sorted((str(p.id),p.root_id,p.policy_version.value) for p in config.projects),
        'policies':sorted((str(p.project_id),str(p.actor_id),p.version.value,sorted(a.value for a in p.allowed),sorted(a.value for a in p.review)) for p in config.policies)})


def store_binding(uow, config):
    with uow.transaction():
        uow._run('INSERT INTO integration_binding VALUES(1,?)',(binding(config).value,))


def check_binding(uow, config):
    with uow.transaction():
        if uow._run('SELECT digest FROM integration_binding WHERE id=1',()).fetchone() != (binding(config).value,):
            raise PersistenceError('Integration binding missing or changed; no automatic adoption')
