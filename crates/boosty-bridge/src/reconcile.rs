use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriberState {
    pub subscriber_id: i64,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedUser {
    pub user_id: String,
    pub subscriber_id: i64,
    pub disabled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    Enable { user_id: String },
    Disable { user_id: String },
    NewSubscriber { subscriber_id: i64 },
}

pub fn reconcile(subscribers: &[SubscriberState], links: &[LinkedUser]) -> Vec<Action> {
    let active_by_id: HashMap<i64, bool> = subscribers
        .iter()
        .map(|s| (s.subscriber_id, s.active))
        .collect();

    let linked_subscriber_ids: HashSet<i64> = links.iter().map(|l| l.subscriber_id).collect();

    let mut actions = Vec::new();

    for link in links {
        let active = active_by_id
            .get(&link.subscriber_id)
            .copied()
            .unwrap_or(false);

        match (active, link.disabled) {
            (true, true) => actions.push(Action::Enable {
                user_id: link.user_id.clone(),
            }),
            (false, false) => actions.push(Action::Disable {
                user_id: link.user_id.clone(),
            }),
            (true, false) | (false, true) => {}
        }
    }

    for sub in subscribers {
        if sub.active && !linked_subscriber_ids.contains(&sub.subscriber_id) {
            actions.push(Action::NewSubscriber {
                subscriber_id: sub.subscriber_id,
            });
        }
    }

    actions
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn sub(id: i64, active: bool) -> SubscriberState {
        SubscriberState {
            subscriber_id: id,
            active,
        }
    }

    fn link(user: &str, id: i64, disabled: bool) -> LinkedUser {
        LinkedUser {
            user_id: user.into(),
            subscriber_id: id,
            disabled,
        }
    }

    #[test]
    fn lapsed_but_enabled_gets_disabled() {
        let actions = reconcile(&[sub(1, false)], &[link("bob", 1, false)]);
        assert_eq!(
            actions,
            vec![Action::Disable {
                user_id: "bob".into()
            }]
        );
    }

    #[test]
    fn unlinked_user_never_touched() {
        assert!(reconcile(&[sub(1, false), sub(2, false)], &[]).is_empty());
    }
}
