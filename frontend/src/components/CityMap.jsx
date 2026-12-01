
import {
    MapContainer,
    GeoJSON,
    CircleMarker,
    Tooltip,
    Popup
} from 'react-leaflet';

import { Map } from 'lucide-react';
import { assets } from '../data/assets';

import 'leaflet/dist/leaflet.css';

// צבעים לפי מצב הרכיב
const statusColors = {
    normal: '#38bdf8',
    entry: '#fbbf24',
    affected: '#f87171'
};

// תיאור מצב הרכיב
const statusNames = {
    normal: 'לא זוהתה פגיעה',
    entry: 'נקודת חדירה',
    affected: 'רכיב שנפגע'
};

export default function CityMap({
    mapData,
    getMonitorStatus
}) {
    return (
        <section className="city-map-card">

            <div className="city-map-header">
                <Map size={22} />
                <h2>מפת העיר אשדוד</h2>
            </div>

            <MapContainer
                center={[31.8014, 34.6435]}
                zoom={12}
                minZoom={11}
                maxZoom={17}
                zoomControl={false}
                attributionControl={true}
                preferCanvas={true}
                style={{
                    height: '100%',
                    width: '100%',
                    background: '#142333'
                }}
            >

                {/* נתוני המפה המקומית */}
                {mapData && (
                    <GeoJSON
                        data={mapData}
                        attribution="&copy; OpenStreetMap contributors"
                        style={{
                            color: '#526779',
                            weight: 1.5,
                            fillColor: '#233b49',
                            fillOpacity: 0.8
                        }}
                        interactive={false}
                    />
                )}

                {/* הצגת רכיבי התשתית */}
                {assets.map(asset => {

                    const status = getMonitorStatus(
                        asset.component_id
                    );

                    const color = statusColors[status]
                        || statusColors.normal;

                    return (
                        <CircleMarker
                            key={asset.component_id}
                            center={asset.position}
                            radius={2}
                            pathOptions={{
                                color: color,
                                weight: 1.5,
                                fillColor: color,
                                fillOpacity: 0.85
                            }}
                        >

                            {/* מזהה הרכיב על המפה */}
                            <Tooltip
                                permanent={false}
                                sticky={false}
                                direction="top"
                                offset={[0, -7]}
                                className="asset-map-label"
                            >
                                {asset.name}
                            </Tooltip>

                            {/* מידע נוסף בלחיצה */}
                            <Popup>
                                <div
                                    className="asset-map-popup"
                                    dir="rtl"
                                >
                                    <h3>{asset.name}</h3>

                                    <p>
                                        מזהה: {asset.component_id}
                                    </p>

                                    <p>
                                        אזור: {asset.zone}
                                    </p>

                                    <strong style={{ color }}>
                                        {statusNames[status]}
                                    </strong>
                                </div>
                            </Popup>

                        </CircleMarker>
                    );
                })}

            </MapContainer>

            {/* מקרא צבעים */}
            <div className="map-legend">

                <span>
                    <i style={{
                        background: statusColors.normal
                    }} />
                    לא זוהתה פגיעה
                </span>

                <span>
                    <i style={{
                        background: statusColors.entry
                    }} />
                    נקודת חדירה
                </span>

                <span>
                    <i style={{
                        background: statusColors.affected
                    }} />
                    רכיב שנפגע
                </span>

            </div>

        </section>
    );
}
