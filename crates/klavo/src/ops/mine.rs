//! Your keys for decrypting, with your previous age key when a file needs it.

use age::x25519::Identity;

use super::Ctx;
use crate::Error;
use crate::config::Person;
use crate::git::{FormerMember, Git};
use crate::sops::AgeKeys;

/// Your age keys, as [`Unlock::identities`](crate::unlock::Unlock::identities)
/// gives them, and, once a file is encrypted only for it, your age key from
/// before your entry got a new salt (see
/// [`Unlock::previous_identity`](crate::unlock::Unlock::previous_identity)).
pub(super) struct Mine {
    ids: Vec<Identity>,
    /// Their age public keys.
    public: Vec<String>,
    keys: AgeKeys,
    /// git's history of `.sops.yaml`; read when a file first needs it.
    former: Option<Vec<FormerMember>>,
    /// Whether your previous key is in `ids`.
    previous: bool,
}

impl Mine {
    /// `former` is git's history of `.sops.yaml`, if it was already read.
    pub(super) fn new(ids: Vec<Identity>, former: Option<Vec<FormerMember>>) -> Mine {
        Mine {
            public: ids.iter().map(|i| i.to_public().to_string()).collect(),
            keys: AgeKeys::from_identities(&ids),
            ids,
            former,
            previous: false,
        }
    }

    /// Your age public keys.
    pub(super) fn public(&self) -> &[String] {
        &self.public
    }

    pub(super) fn keys(&self) -> &AgeKeys {
        &self.keys
    }

    /// Whether one of your keys is among `recipients`, a file's. When none
    /// is, your previous age key is looked for first (`people` is who
    /// `.sops.yaml` lists now). Without git or its history, there is none.
    pub(super) fn can_read(
        &mut self,
        ctx: &mut Ctx,
        people: &[Person],
        recipients: &[String],
    ) -> Result<bool, Error> {
        let readable = |public: &[String]| recipients.iter().any(|r| public.contains(r));
        if readable(&self.public) || self.previous {
            return Ok(readable(&self.public));
        }
        let former = match &mut self.former {
            Some(former) => former,
            // Without git, nothing was listed before.
            none => none.insert(Git::new(ctx.ws).former_members().unwrap_or_default()),
        };
        if let Some(id) = ctx
            .unlock
            .previous_identity(people, ctx.key, former, recipients)?
        {
            self.public.push(id.to_public().to_string());
            self.ids.push(id);
            self.keys = AgeKeys::from_identities(&self.ids);
            self.previous = true;
        }
        Ok(readable(&self.public))
    }
}
