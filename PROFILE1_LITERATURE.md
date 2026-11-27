# Literature relevant to ECMA-434 Profile 1

Search date: 27 November 2026. I searched for empirical attacks naming ECMA-434 Profile 1, NLIP transport security, and NLIP agent authentication. I did not find a paper reporting a successful exploit of a named ECMA-434 Profile 1 implementation. This is a bounded search result, not proof that no such work exists.

| Source | Relevance | Attack evidence? |
| --- | --- | --- |
| [ECMA-434, §7.1](https://ecma-international.org/wp-content/uploads/ECMA-434_1st_edition_december_2025.pdf) | Normative Profile 1 requirements: TLS with message integrity on client–agent and agent–agent links, client authentication of the agent, and ethical lifecycle/public statement | Defines requirements; no implementation attack experiment |
| [Aiyagari et al., Security design for NLIP, SPIE 2025](https://experts.illinois.edu/en/publications/security-design-for-nlip-a-universal-protocol-for-ai-enabled-syst/) | Discusses wire integrity, authentication, authorization, and endpoint security | The available abstract describes design approaches, not a measured Profile 1 attack |
| [Xing et al., The Natural Language Interaction Protocol and Standard for AI Agents, 2026](https://arxiv.org/abs/2609.04135) | Explains NLIP design, transport bindings, security considerations, and reference implementation | Abstract does not report a measured Profile 1 attack |
| [Aiyagari et al., An Overview of the Natural Language Interaction Protocol, AAAI workshop](https://sensifylab.cis.udel.edu/docs/2025-Aiyagari-AAAI-25-AnOverviewOfTheNaturalLanguageInteractionProtocol-Workshop.pdf) | Early requirements for encrypted transport and authentication | Requirements paper, not a Profile 1 attack report |

The [NLIP Security Working Group guidelines](https://github.com/nlip-project/security_guidelines) give practical threat and control context, but they are not an empirical attack paper. The local experiments in this repository are original controlled tests on a disposable SDK example. They should not be attributed to these publications or to an organization's deployment.
