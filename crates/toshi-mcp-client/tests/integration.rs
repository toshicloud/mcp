//! The client through its public seams: fake servers behind a fake connector on a clock only the tests and the servers
//! move ([`rig`]), and the Streamable HTTP transport over a fake backend ([`http`]).

mod integration {
    mod cache;
    mod catalog;
    mod elicitation;
    mod first_pin;
    mod http;
    mod names;
    mod protocol;
    mod rig;
    mod tasks;
    mod timeouts;
}
