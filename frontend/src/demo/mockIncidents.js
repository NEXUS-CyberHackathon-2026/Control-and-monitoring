
export const mockIncidents = [
    {
        incident_id: 'inc-001',
        status: 'investigating',
        created_at: '2026-12-01T10:09:05Z',

        detection: {
            detection_id: 'det-007',
            verdict: 'attack',
            confidence: 0.85,
            components: [
                'mgmt-01',
                'tc-01',
                'vms-01'
            ],
            evidence: [
                'evt-000118',
                'evt-000121',
                'evt-000123'
            ],
            reason: 'התחברות אחרי 5 כישלונות, ואחריה שינויים בשני רכיבים'
        }
    }
];

export const mockInvestigations = [
    {
        incident_id: 'inc-001',
        attack_type: 'compromised_admin_account',
        entry_point: 'mgmt-01',
        affected_components: [
            'tc-01',
            'vms-01'
        ],
        affected_services: [
            'traffic_flow',
            'road_info'
        ],
        severity: 'high',
        summary: 'תוקף השתלט על חשבון ניהול ושינה הגדרות ברמזור ובשלט'
    }
];

export const mockContainment = [
    {
        incident_id: 'inc-001',
        options: [
            {
                option_id: 'opt-1',
                action: 'isolate',
                target: 'mgmt-01',
                stops_threat: 'full',
                service_impact: [],
                risk: 'low',
                recommended: true,
                reason: 'מנתק את התוקף; הרמזורים ממשיכים בתוכנית מקומית'
            },
            {
                option_id: 'opt-2',
                action: 'shutdown',
                target: 'tc-01',
                stops_threat: 'partial',
                service_impact: [
                    'traffic_flow',
                    'emergency_priority'
                ],
                risk: 'high',
                recommended: false,
                reason: 'עוצר את השינוי ברמזור אבל לא את התוקף, ומשבית תיעדוף אמבולנסים'
            }
        ]
    }
];
