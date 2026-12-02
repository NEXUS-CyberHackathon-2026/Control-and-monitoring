
import CityMap from '../components/CityMap';
import ashdodMap from '../data/ashdod.geojson?raw';

import {
    Shield,
    Activity,
    ShieldAlert
} from 'lucide-react';

import { assets } from '../data/assets';
import { useLiveMonitor } from './useLiveMonitor';
import MonitorCard from '../components/MonitorCard';
import IncidentCard from '../components/IncidentCard';

import {
    mockIncidents,
    mockInvestigations,
    mockContainment
} from './mockIncidents';

import '../App.css';

const mapData = JSON.parse(ashdodMap);

function DemoApp() {
    const monitors = useLiveMonitor();

    // קביעת מצב הרכיב בהתאם לנתוני החקירה
    function getMonitorStatus(componentId) {
        const activeInvestigations = mockInvestigations.filter(
            investigation => mockIncidents.some(
                incident =>
                    incident.incident_id === investigation.incident_id
            )
        );

        // נקודת החדירה למערכת
        if (activeInvestigations.some(
            item => item.entry_point === componentId
        )) {
            return 'entry';
        }

        // רכיב שנפגע במתקפה
        if (activeInvestigations.some(
            item => item.affected_components?.includes(componentId)
        )) {
            return 'affected';
        }

        // לא זוהתה פגיעה ברכיב
        return 'normal';
    }

    return (
        <div className="dashboard" dir="rtl">

            <header className="dashboard-header">

                <div className="brand">
                    <Shield size={42} color="#38bdf8" />

                    <div>
                        <h1>NEXUS</h1>
                        <p>מרכז שליטה ובקרת סייבר עירוני</p>
                    </div>
                </div>

                <div className="system-status">
                    <Activity size={18} />
                    <span>מצב הדגמה</span>
                </div>

            </header>

            <main className="dashboard-content">

                <h2>תמונת מצב עירונית</h2>
                <p>ניטור מערכות ותשתיות בזמן אמת</p>

                {/* שורת המוניטורים */}
                <div className="monitors-grid">

                    {assets.map(asset => (
                        <MonitorCard
                            key={asset.component_id}
                            asset={asset}
                            points={monitors[asset.component_id]}
                            status={getMonitorStatus(asset.component_id)}
                        />
                    ))}

                </div>

                {/* האזור התחתון של המסך */}
                <div className="dashboard-bottom">

                    {/* מפת העיר - צד שמאל */}
                    <CityMap
                        mapData={mapData}
                        getMonitorStatus={getMonitorStatus}
                    />

                    {/* מתקפות פעילות - צד ימין */}
                    <section className="incidents-section">

                        <div className="section-heading">

                            <ShieldAlert size={23} color="#f87171" />

                            <h2>מתקפות פעילות</h2>

                            <span className="incident-count">
                                {mockIncidents.length}
                            </span>

                        </div>

                        <div className="incidents-grid">

                            {mockIncidents.map(incident => (

                                <IncidentCard
                                    key={incident.incident_id}
                                    incident={incident}

                                    investigation={
                                        mockInvestigations.find(item =>
                                            item.incident_id ===
                                            incident.incident_id
                                        )
                                    }

                                    containment={
                                        mockContainment.find(item =>
                                            item.incident_id ===
                                            incident.incident_id
                                        )
                                    }
                                />

                            ))}

                        </div>

                    </section>

                </div>

            </main>

        </div>
    );
}

export default DemoApp;
